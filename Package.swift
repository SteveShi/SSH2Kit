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
  url: "https://github.com/SteveShi/SSH2Kit/releases/download/v1.3.32/libssh2kit.xcframework.zip",
  checksum: "3e5eea92987cb827e2ccabcdf0e7b33e7e1eec81ed4fd15042d74eb52a967f32"
        ),
        .testTarget(
  name: "SSH2KitTests",
  dependencies: ["SSH2Kit"]
        )
    ]
)
