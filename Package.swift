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
  url: "https://github.com/SteveShi/SSH2Kit/releases/download/v1.3.37/libssh2kit.xcframework.zip",
  checksum: "2eb47d78d1fa58bea4df78590d55cf08d76ac49fe817c284535f14b9bda44dca"
        ),
        .testTarget(
  name: "SSH2KitTests",
  dependencies: ["SSH2Kit"]
        )
    ]
)
