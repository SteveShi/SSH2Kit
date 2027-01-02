---
id: aws-lc-crypto-standardization
title: Adopt AWS-LC as crypto backend
category: decision
status: active
created: "2026-08-21T06:38:38"
updated: "2027-01-03T05:09:15"
---

<!-- compiled_truth -->
Standardized on **AWS-LC** (`v5.19.0`) paired with **libssh2** (`libssh2-1.11.1`) statically merged via `libtool -static` into `libssh2kit.xcframework` (`Package.swift` remote binary target, `SSH2Kit` v1.3.39):

- **Supply-Chain SHA Pinning**: `auto_update.yml` resolves upstream release tags to commit SHAs (`upstream_awslc.txt`, `upstream_libssh2.txt` stored as `"<tag> <sha>"`) and passes them to `scripts/build_awslc.sh` / `scripts/build_libssh2.sh` for detached-SHA checkout without `sed` script patching.
- **Explicit-Module Header Isolation**: Installs AWS-LC OpenSSL headers under an `openssl/` subdirectory (`libssh2kit_headers/openssl/`) so AWS-LC's compat `<time.h>` (`#include <openssl/posix_time.h>`) does not shadow the macOS 27 SDK `<time.h>`. Syncs `Sources/Clibssh2/include/` (`libssh2.h`, `libssh2_sftp.h`) with each build.
- **CI Runner & Verification**: `.github/workflows/auto_update.yml` runs on `xcode-27` (selectable `xcode-27`/`macos-26`/`macos-15`) with preinstalled `cmake`, SHA-pinned GitHub Actions (`actions/checkout` v7, `actions/setup-go` v6), and local `swift build` + `swift test` before release publishing. Related: [[security-concurrency-and-io-hardening]].


## Timeline

- time: 2026-08-21T06:38:38
  kind: decision
  summary: "Created this page: Adopt AWS-LC as crypto backend"
  source: git log
  affects: [aws-lc-crypto-standardization]

- time: 2026-08-21T06:38:38
  kind: decision
  summary: Adopted AWS-LC crypto backend.
  source: git log
  affects: [aws-lc-crypto-standardization]

- time: 2027-01-03T05:09:15
  kind: decision
  summary: "Update with AWS-LC v5.19.0 / libssh2-1.11.1 SHA pinning, openssl/ header isolation, Clibssh2 sync, and xcode-27 CI"
  source: "Package.swift, scripts/build_awslc.sh, scripts/build_libssh2.sh, .github/workflows/auto_update.yml"
  affects: [aws-lc-crypto-standardization]
