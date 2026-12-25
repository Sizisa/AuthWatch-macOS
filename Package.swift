// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "AuthWatch",
  platforms: [.macOS(.v15)],
  targets: [
    .executableTarget(name: "AuthWatch"),
    .testTarget(name: "AuthWatchTests", dependencies: ["AuthWatch"]),
  ],
  swiftLanguageModes: [.v5]
)
