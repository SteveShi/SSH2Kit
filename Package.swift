// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SSH2Kit",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(
  name: "SSH2Kit",
  targets: ["SSH2Kit"]
        )
    ],
    targets: [
        .target(
  name: "SSH2Kit",
  dependencies: ["Clibssh2"]
        ),
        .target(
  name: "Clibssh2",
  dependencies: ["libssh2kit"]
        ),
        .binaryTarget(
  name: "libssh2kit",
  url: "https://github.com/SteveShi/SSH2Kit/releases/download/v1.3.34/libssh2kit.xcframework.zip",
  checksum: "76c36251a724169e2b0dce99d73b7fc77c758a5074efb28bbf00f90ffdb4f2dd"
        ),
        .testTarget(
  name: "SSH2KitTests",
  dependencies: ["SSH2Kit"]
        )
    ]
)
