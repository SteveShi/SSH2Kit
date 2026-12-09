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
  url: "https://github.com/SteveShi/SSH2Kit/releases/download/v1.3.35/libssh2kit.xcframework.zip",
  checksum: "7c7d0c7255c602dbff3d7be10a3e4e29c4f12fe2690551f83cb938d5c7c6c1d8"
        ),
        .testTarget(
  name: "SSH2KitTests",
  dependencies: ["SSH2Kit"]
        )
    ]
)
