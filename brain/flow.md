---
slug: flow
title: Key flows
role: key flows
updated: "2027-01-03T05:09:48"
---

# Key flows

```mermaid
sequenceDiagram
    autonumber
    Host->>Session: connect(host, port, username, auth)
    Session->>IO: Non-blocking TCP connect + 15s handshake socket timeout
    IO->>FFI: libssh2_session_handshake() via custom recv/send (socketFD, -EAGAIN, ECANCELED)
    Session->>Auth: KnownHostsStore.check() -> SHA-256 HostKeyStatus on untrusted/mismatch
    Session->>FFI: Authenticate (password prioritized, optional allowAgentFallback, key path normalized)
    Host->>SFTP: list() / download() / upload() via withSFTPSession on ioQueue
    Host-->>Session: cancelActiveOperation() -> nonisolated SSHCancelFlag aborts blocking C I/O
```
