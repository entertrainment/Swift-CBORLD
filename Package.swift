// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "SwiftCBORLD",
  platforms: [
    .macOS(.v13),
    .iOS(.v16),
    .tvOS(.v16),
    .watchOS(.v9),
    .visionOS(.v1),
  ],
  products: [
    .library(name: "CBORLD", targets: ["CBORLD"]),
    .library(name: "CBORLDCompute", targets: ["CBORLDCompute"]),
    .library(name: "CBORLDCDDL", targets: ["CBORLDCDDL"]),
    .library(name: "CBORLDCOSE", targets: ["CBORLDCOSE"]),
    .library(name: "CBORLDDiagnostic", targets: ["CBORLDDiagnostic"]),
    .executable(name: "cborld", targets: ["CBORLDTool"]),
    .library(name: "CBORLDMCP", targets: ["CBORLDMCP"]),
    .executable(name: "cborld-mcp", targets: ["CBORLDMCPTool"]),
  ],
  targets: [
    .target(name: "CBORLD"),
    .target(name: "CBORLDCompute", dependencies: ["CBORLD"]),
    // A native CDDL (RFC 8610) parser and validator over `CBORItem`.
    .target(name: "CBORLDCDDL", dependencies: ["CBORLD"]),
    // COSE_Sign1 and CWT on the generic CBOR data model.
    .target(name: "CBORLDCOSE", dependencies: ["CBORLD"]),
    // RFC 8949 diagnostic notation and annotated hex for any CBOR.
    .target(name: "CBORLDDiagnostic", dependencies: ["CBORLD"]),
    // The `cborld` command. Its commands live in a library target so tests
    // can run them in-process.
    .target(
      name: "CBORLDCommandLine",
      dependencies: ["CBORLD", "CBORLDCDDL", "CBORLDCOSE", "CBORLDDiagnostic"]),
    .executableTarget(name: "CBORLDTool", dependencies: ["CBORLDCommandLine"]),
    // The `cborld-mcp` Model Context Protocol server. Its protocol core and
    // tools live in a library target so tests can run them in-process and
    // other modules can register tools.
    .target(
      name: "CBORLDMCP",
      dependencies: ["CBORLD", "CBORLDCDDL", "CBORLDCOSE", "CBORLDDiagnostic"]),
    .executableTarget(name: "CBORLDMCPTool", dependencies: ["CBORLDMCP"]),
    .testTarget(
      name: "CBORLDTests",
      dependencies: ["CBORLD", "CBORLDCompute"],
      resources: [.copy("Fixtures")]),
    .testTarget(
      name: "CBORLDComputeTests",
      dependencies: ["CBORLD", "CBORLDCompute"]),
    .testTarget(
      name: "CBORLDCDDLTests",
      dependencies: ["CBORLD", "CBORLDCDDL"]),
    .testTarget(
      name: "CBORLDCOSETests",
      dependencies: ["CBORLD", "CBORLDCOSE"]),
    .testTarget(
      name: "CBORLDDiagnosticTests",
      dependencies: ["CBORLD", "CBORLDDiagnostic"]),
    .testTarget(
      name: "CBORLDCommandLineTests",
      dependencies: ["CBORLD", "CBORLDCommandLine"]),
    .testTarget(
      name: "CBORLDMCPTests",
      dependencies: ["CBORLD", "CBORLDMCP"]),
  ]
)
