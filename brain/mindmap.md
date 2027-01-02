---
slug: mindmap
title: Feature mindmap
role: feature mindmap
updated: "2027-01-03T05:09:48"
---

# Feature mindmap

```mermaid
mindmap
  root((SSH2Kit))
    SSHSession Actor
      FIFO withSessionLock & ioQueue
      Custom IO Callbacks (socketFD, -EAGAIN, ECANCELED)
      Nonisolated cancelActiveOperation()
      Password Priority & Normalized Key Paths
      executeCommand & PTY Resize
    Security & Storage
      KnownHostsStore (fcntl lock, 0o600 atomic write, IPv6, HMAC-SHA1)
      HostKeyFingerprint SHA-256
      KeychainStore (WhenUnlockedThisDeviceOnly, No iCloud Sync)
    SFTPService Actor
      isSafeEntryName Traversal Guard
      Atomic 0o600 Download & fstat Regular-File Upload
      Cached SFTP Handle & Task Cancellation Isolation
    Crypto & Build
      libssh2-1.11.1 + AWS-LC v5.19.0
      SHA-Pinned auto_update.yml (xcode-27)
```
