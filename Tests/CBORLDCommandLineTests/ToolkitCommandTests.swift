import CBORLD
import Foundation
import XCTest

@testable import CBORLDCommandLine

/// The commands for any CBOR: `diag`, `cddl`, and `cose`.
final class ToolkitCommandTests: XCTestCase {
  /// RFC 8392 Appendix A.3, Figure 10: a CWT signed with ES256.
  private let signedCWT =
    "d28443a10126a104524173796d6d657472696345434453413235365850a701756"
    + "36f61703a2f2f61732e6578616d706c652e636f6d02656572696b77037818636f"
    + "61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a5610d"
    + "9f0061a5610d9f007420b7158405427c1ff28d23fbad1f29c4c7c6a555e601d6f"
    + "a29f9179bc3d7438bacaca5acd08c8d4d4f96131680c429a01f85951ecee743a5"
    + "2b9b63632c57209120e1c9e30"

  /// RFC 8392 Appendix A.2.3, Figure 8: the ECDSA P-256 key that signed it.
  private let key =
    "a72358206c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858"
    + "bc206c1922582060f7f1a780d8a783bfb7a2dd6b2796e8128dbbcef9d3d168db"
    + "9529971a36e7b9215820143329cce7868e416927599cf65a34f3ce2ffda55a7e"
    + "ca69ed8919a394d42f0f2001010202524173796d6d6574726963454344534132"
    + "35360326"

  private func workspace(input: String = "") -> Workspace {
    let workspace = Workspace()
    workspace.standardInput = Data(input.utf8)
    return workspace
  }

  // MARK: diag

  func testDiagPrintsNotationPrettyAndAnnotatedHex() async {
    let workspace = workspace(input: "a26161016162820203")
    var status = await workspace.run("diag", "--hex")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertEqual(workspace.standardOutput, "{\"a\": 1, \"b\": [2, 3]}\n")

    workspace.reset(standardInput: Data("a26161016162820203".utf8))
    status = await workspace.run("diag", "--hex", "--pretty")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertGreaterThan(workspace.standardOutput.split(separator: "\n").count, 3)

    workspace.reset(standardInput: Data("a26161016162820203".utf8))
    status = await workspace.run("diag", "--hex", "--annotate", "--offsets")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertTrue(workspace.standardOutput.contains("# map(2)"), workspace.standardOutput)
    XCTAssertTrue(workspace.standardOutput.hasPrefix("0000"), workspace.standardOutput)
  }

  func testDiagShowsIndefiniteLengthsAndSequences() async {
    let workspace = workspace(input: "9f0102ff")
    var status = await workspace.run("diag", "--hex")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertEqual(workspace.standardOutput, "[_ 1, 2]\n")

    workspace.reset(standardInput: Data("9f0102ff".utf8))
    status = await workspace.run("diag", "--hex", "--untrusted")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardError.contains("ERR_NOT_CBOR"), workspace.standardError)

    workspace.reset(standardInput: Data("0102".utf8))
    status = await workspace.run("diag", "--hex")
    XCTAssertEqual(status, 1, "two items are not one data item")

    workspace.reset(standardInput: Data("0102".utf8))
    status = await workspace.run("diag", "--hex", "--sequence")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertEqual(workspace.standardOutput, "1, 2\n")
  }

  func testDiagReverseWritesCBOR() async {
    let workspace = workspace(input: "{\"a\": 1, \"b\": [2, 3]}")
    var status = await workspace.run("diag", "--reverse", "--hex")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertEqual(workspace.standardOutput, "a26161016162820203\n")

    workspace.reset(standardInput: Data("[1, 2".utf8))
    status = await workspace.run("diag", "--reverse", "--hex")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardError.contains("line 1"), workspace.standardError)

    workspace.reset(standardInput: Data("1".utf8))
    workspace.isTerminal = true
    status = await workspace.run("diag", "--reverse")
    XCTAssertEqual(status, 2, "binary output is never written to a terminal")
  }

  func testDiagUsageErrors() async {
    let workspace = workspace(input: "00")
    for arguments in [
      ["diag", "--hex", "--offsets"],
      ["diag", "--hex", "--annotate", "--pretty"],
      ["diag", "--reverse", "--annotate"],
      ["diag", "--schema", "x"],
    ] {
      workspace.reset(standardInput: Data("00".utf8))
      let status = await workspace.run(arguments)
      XCTAssertEqual(status, 2, arguments.joined(separator: " "))
    }
  }

  // MARK: cddl

  private let schema = """
    person = {
      name: tstr,
      ? age: uint,
    }
    other = [* int]
    """

  func testCDDLValidatesAndReportsMismatches() async throws {
    let workspace = workspace()
    workspace.files["person.cddl"] = Data(schema.utf8)
    // {"name": "a"}
    workspace.standardInput = Data("a1646e616d656161".utf8)
    var status = await workspace.run("cddl", "--schema", "person.cddl", "--hex")
    XCTAssertEqual(status, 0, workspace.standardError)
    XCTAssertEqual(workspace.standardOutput, "valid\n")

    // {"name": 1}
    workspace.reset(standardInput: Data("a1646e616d6501".utf8))
    status = await workspace.run("cddl", "--schema", "person.cddl", "--hex")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardOutput.hasPrefix("invalid\n"), workspace.standardOutput)
    XCTAssertGreaterThan(workspace.standardOutput.split(separator: "\n").count, 1)

    // [1, -2] against the second rule, as JSON.
    workspace.reset(standardInput: Data("820121".utf8))
    status = await workspace.run(
      "cddl", "--schema", "person.cddl", "--rule", "other", "--hex", "--json")
    XCTAssertEqual(status, 0, workspace.standardError)
    let report = try JSONValue(data: Data(workspace.standardOutput.utf8))
    XCTAssertEqual(report.objectValue?["valid"], true)
    XCTAssertEqual(report.objectValue?["rule"], "other")

    // A sequence with one bad item.
    workspace.reset(standardInput: Data("a1646e616d656161 00".utf8))
    status = await workspace.run("cddl", "--schema", "person.cddl", "--hex", "--sequence")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardOutput.contains("item 0: valid"), workspace.standardOutput)
    XCTAssertTrue(workspace.standardOutput.contains("item 1: invalid"), workspace.standardOutput)
  }

  func testCDDLNoVerdict() async throws {
    // A rule that never ends reaches the work limit: not valid, and not
    // reported as a mismatch either.
    let workspace = workspace(input: "00")
    workspace.files["loop.cddl"] = Data("a = a".utf8)
    var status = await workspace.run("cddl", "--schema", "loop.cddl", "--hex")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardOutput.hasPrefix("no verdict\n"), workspace.standardOutput)
    XCTAssertTrue(workspace.standardOutput.contains("resourceLimit: "), workspace.standardOutput)

    workspace.reset(standardInput: Data("00".utf8))
    status = await workspace.run("cddl", "--schema", "loop.cddl", "--hex", "--json")
    XCTAssertEqual(status, 1)
    let report = try JSONValue(data: Data(workspace.standardOutput.utf8))
    let item = report.objectValue?["items"]?.arrayValue?.first
    XCTAssertEqual(item?.objectValue?["verdict"], "no verdict")
    XCTAssertEqual(
      item?.objectValue?["errors"]?.arrayValue?.first?.objectValue?["kind"], "resourceLimit")

    // A prelude name is a rule too.
    workspace.reset(standardInput: Data("00".utf8))
    status = await workspace.run("cddl", "--schema", "loop.cddl", "--rule", "uint", "--hex")
    XCTAssertEqual(status, 0)
    XCTAssertEqual(workspace.standardOutput, "valid\n")
  }

  func testCDDLErrors() async {
    let workspace = workspace(input: "00")
    workspace.files["person.cddl"] = Data(schema.utf8)
    workspace.files["broken.cddl"] = Data("person = {".utf8)
    var status = await workspace.run("cddl", "--hex")
    XCTAssertEqual(status, 2, "the schema is required")

    workspace.reset(standardInput: Data("00".utf8))
    status = await workspace.run("cddl", "--schema", "person.cddl", "--rule", "nobody", "--hex")
    XCTAssertEqual(status, 2)

    workspace.reset(standardInput: Data("00".utf8))
    status = await workspace.run("cddl", "--schema", "broken.cddl", "--hex")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardError.contains("broken.cddl"), workspace.standardError)

    workspace.reset(standardInput: Data("ff".utf8))
    status = await workspace.run("cddl", "--schema", "person.cddl", "--hex")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardError.contains("ERR_NOT_CBOR"), workspace.standardError)
  }

  // MARK: cose

  func testCOSEDescribesAMessageWithoutAKey() async throws {
    let workspace = workspace(input: signedCWT)
    var status = await workspace.run("cose", "--hex")
    XCTAssertEqual(status, 0, workspace.standardError)
    let output = workspace.standardOutput
    XCTAssertTrue(output.contains("structure: COSE_Sign1 (tagged)"), output)
    XCTAssertTrue(output.contains("algorithm: ES256 (protected)"), output)
    XCTAssertTrue(output.contains("payload: 80 bytes"), output)
    XCTAssertTrue(output.contains("signature: 64 bytes"), output)
    XCTAssertTrue(output.contains("verification: not requested"), output)

    workspace.reset(standardInput: Data(signedCWT.utf8))
    status = await workspace.run("cose", "--hex", "--json")
    XCTAssertEqual(status, 0, workspace.standardError)
    let report = try JSONValue(data: Data(workspace.standardOutput.utf8))
    XCTAssertEqual(report.objectValue?["algorithm"], "ES256")
    XCTAssertNil(report.objectValue?["verified"])
  }

  func testCOSERejectsOtherStructuresAndMisuse() async {
    let workspace = workspace(input: "83010203")
    var status = await workspace.run("cose", "--hex")
    XCTAssertEqual(status, 1)
    XCTAssertTrue(workspace.standardError.contains("ERR_COSE"), workspace.standardError)

    workspace.files["aad"] = Data([1])
    workspace.reset(standardInput: Data(signedCWT.utf8))
    status = await workspace.run("cose", "--hex", "--aad", "aad")
    XCTAssertEqual(status, 2, "--aad needs --key")
  }

  #if canImport(CryptoKit)
    func testCOSEVerifiesThePublishedCWT() async throws {
      let workspace = workspace(input: signedCWT)
      workspace.files["key.hex"] = Data((key + "\n").utf8)
      var status = await workspace.run("cose", "--hex", "--key", "key.hex")
      XCTAssertEqual(status, 0, workspace.standardError)
      XCTAssertTrue(
        workspace.standardOutput.contains("verification: verified"), workspace.standardOutput)

      // The same key as CBOR bytes, with the report as JSON.
      workspace.files["key.cbor"] = try CommandContext.bytes(fromHex: key)
      workspace.reset(standardInput: Data(signedCWT.utf8))
      status = await workspace.run("cose", "--hex", "--key", "key.cbor", "--json")
      XCTAssertEqual(status, 0, workspace.standardError)
      let report = try JSONValue(data: Data(workspace.standardOutput.utf8))
      XCTAssertEqual(report.objectValue?["verified"], true)

      // The token expired in 2015, so the validity check fails the command.
      workspace.reset(standardInput: Data(signedCWT.utf8))
      status = await workspace.run("cose", "--hex", "--key", "key.hex", "--cwt")
      XCTAssertEqual(status, 1)
      let output = workspace.standardOutput
      XCTAssertTrue(output.contains("verification: verified"), output)
      XCTAssertTrue(output.contains("coap://as.example.com"), output)
      XCTAssertTrue(output.contains("validity now: expired"), output)
    }

    func testCOSEReportsATamperedMessageAndAWrongAAD() async {
      // One payload byte changed: "erikw" becomes "frikw".
      let tampered = signedCWT.replacingOccurrences(of: "656572696b77", with: "656672696b77")
      XCTAssertNotEqual(tampered, signedCWT)
      let workspace = workspace(input: tampered)
      workspace.files["key.hex"] = Data(key.utf8)
      workspace.files["aad"] = Data([1])
      var status = await workspace.run("cose", "--hex", "--key", "key.hex")
      XCTAssertEqual(status, 1)
      XCTAssertTrue(
        workspace.standardOutput.contains("verification: invalid signature"),
        workspace.standardOutput)

      workspace.reset(standardInput: Data(signedCWT.utf8))
      status = await workspace.run("cose", "--hex", "--key", "key.hex", "--aad", "aad")
      XCTAssertEqual(status, 1)
      XCTAssertTrue(
        workspace.standardOutput.contains("verification: invalid signature"),
        workspace.standardOutput)

      workspace.reset(standardInput: Data(signedCWT.utf8))
      status = await workspace.run("cose", "--hex", "--key", "key.hex", "--payload", "aad")
      XCTAssertEqual(status, 1, "a detached payload for an attached message is not verified")
      XCTAssertTrue(
        workspace.standardOutput.contains("verification: not checked"), workspace.standardOutput)
    }
  #endif

  func testOverviewListsTheNewCommands() async {
    let workspace = workspace()
    let status = await workspace.run("help")
    XCTAssertEqual(status, 0)
    for command in ["diag", "cddl", "cose"] {
      XCTAssertTrue(workspace.standardOutput.contains("  \(command) "), command)
      workspace.reset()
      let helpStatus = await workspace.run("help", command)
      XCTAssertEqual(helpStatus, 0, command)
      XCTAssertTrue(workspace.standardOutput.contains("Usage: cborld \(command)"), command)
      workspace.reset()
      _ = await workspace.run("help")
    }
  }
}
