---
slug: architecture
title: System architecture
role: system architecture
updated: "2027-01-03T05:09:48"
---

# System architecture

```mermaid
graph TD
    Host[Host App e.g. MacSSH] --> Session[SSHSession Actor + withSessionLock]
    Host --> SFTP[SFTPService Actor]
    SFTP --> Session
    Session --> Auth[SSHAuth + KeychainStore + KnownHostsStore]
    Session --> IO[Custom IO Callbacks + SSHCancelFlag + ioQueue]
    IO --> FFI[Clibssh2 C-FFI]
    FFI --> XC[libssh2kit.xcframework: libssh2 1.11.1 + AWS-LC v5.19.0]
```

See [[aws-lc-crypto-standardization]] and [[security-concurrency-and-io-hardening]].
