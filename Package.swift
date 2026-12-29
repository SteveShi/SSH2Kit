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
  url: "https://github.com/SteveShi/SSH2Kit/releases/download/v1.3.39/libssh2kit.xcframework.zip",
  checksum: "91f556af31a74778a2a17bb3ca70bbf5b137575212af718b6aece5356883ed2c"
        ),
        .testTarget(
  name: "SSH2KitTests",
  dependencies: ["SSH2Kit"]
        )
    ]
)
