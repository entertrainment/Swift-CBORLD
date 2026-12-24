import CBORLD
import Foundation
import XCTest

@testable import CBORLDMCP

/// The tools for any CBOR: `cbor_diagnose`, `cddl_validate`, and `cose_sign1`.
final class CBORToolkitToolTests: XCTestCase {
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

  private func harness() throws -> Harness {
    try Harness(tools: CBORLDTools.all + CBORToolkitTools.all)
  }

  private func errorCode(_ outcome: ToolOutcome) -> String? {
    outcome.json?["error"]?["code"]?.stringValue
  }

  func testToolsRegisterBesideTheCBORLDTools() async throws {
    let harness = try harness()
    try await harness.initialize()
    let tools = try await harness.listedTools()
    let names = tools.compactMap { $0["name"]?.stringValue }
    XCTAssertEqual(names.count, 9)
    XCTAssertEqual(Set(names).count, 9)
    XCTAssertEqual(Array(names.suffix(3)), ["cbor_diagnose", "cddl_validate", "cose_sign1"])
    for tool in tools.suffix(3) {
      XCTAssertEqual(tool["inputSchema"]?["type"], "object")
      XCTAssertEqual(tool["inputSchema"]?["additionalProperties"], false)
      XCTAssertEqual(tool["annotations"]?["readOnlyHint"], true)
    }
  }

  // MARK: cbor_diagnose

  func testDiagnoseNotationAndAnnotatedHex() async throws {
    let harness = try harness()
    let notation = try await harness.call("cbor_diagnose", ["hex": "a26161016162820203"])
    XCTAssertFalse(notation.isError)
    XCTAssertEqual(notation.json, ["text": "{\"a\": 1, \"b\": [2, 3]}", "byteCount": 9])

    let pretty = try await harness.call(
      "cbor_diagnose", ["hex": "a26161016162820203", "pretty": true])
    XCTAssertTrue(pretty.json?["text"]?.stringValue?.contains("\n") == true)

    let annotated = try await harness.call(
      "cbor_diagnose", ["hex": "a26161016162820203", "format": "annotated-hex"])
    let text = try XCTUnwrap(annotated.json?["text"]?.stringValue)
    XCTAssertTrue(text.contains("# map(2)"), text)
    XCTAssertTrue(text.hasPrefix("0000"), text)

    let sequence = try await harness.call("cbor_diagnose", ["hex": "0102", "sequence": true])
    XCTAssertEqual(sequence.json?["text"], "1, 2")

    let widths = try await harness.call("cbor_diagnose", ["hex": "1801", "indicators": true])
    XCTAssertEqual(widths.json?["text"], "1_0")
  }

  func testDiagnosePolicyAndFailures() async throws {
    let harness = try harness()
    let refused = try await harness.call("cbor_diagnose", ["hex": "9f0102ff"])
    XCTAssertTrue(refused.isError)
    XCTAssertEqual(errorCode(refused), "ERR_NOT_CBOR")

    let permissive = try await harness.call(
      "cbor_diagnose", ["hex": "9f0102ff", "policy": "permissive"])
    XCTAssertEqual(permissive.json?["text"], "[_ 1, 2]")

    let malformed = try await harness.call("cbor_diagnose", ["hex": "18"])
    XCTAssertEqual(errorCode(malformed), "ERR_NOT_CBOR")

    let unknown = try await harness.call("cbor_diagnose", ["hex": "00", "colour": true])
    XCTAssertEqual(errorCode(unknown), "ERR_INVALID_ARGUMENTS")

    let badFormat = try await harness.call("cbor_diagnose", ["hex": "00", "format": "xml"])
    XCTAssertEqual(errorCode(badFormat), "ERR_INVALID_ARGUMENTS")

    let noInput = try await harness.call("cbor_diagnose", [:])
    XCTAssertEqual(errorCode(noInput), "ERR_INVALID_ARGUMENTS")
  }

  // MARK: cddl_validate

  private let schema = "person = { name: tstr, ? age: uint }\nother = [* int]\n"

  func testCDDLValidate() async throws {
    let harness = try harness()
    // {"name": "a"}
    let valid = try await harness.call(
      "cddl_validate", ["hex": "a1646e616d656161", "schema": .string(schema)])
    XCTAssertFalse(valid.isError)
    XCTAssertEqual(
      valid.json, ["valid": true, "verdict": "valid", "rule": "person", "errors": []])

    // {"name": 1} is a mismatch, which is a result and not a failure.
    let invalid = try await harness.call(
      "cddl_validate", ["hex": "a1646e616d6501", "schema": .string(schema)])
    XCTAssertFalse(invalid.isError)
    XCTAssertEqual(invalid.json?["valid"], false)
    XCTAssertEqual(invalid.json?["verdict"], "invalid")
    let first = invalid.json?["errors"]?.arrayValue?.first
    XCTAssertEqual(first?["kind"], "mismatch")
    XCTAssertEqual(first?["path"], "/name")

    let other = try await harness.call(
      "cddl_validate", ["hex": "820121", "schema": .string(schema), "rule": "other"])
    XCTAssertEqual(other.json?["valid"], true)
    XCTAssertEqual(other.json?["rule"], "other")
  }

  /// A result that is not "valid" says whether the item was shown to be
  /// wrong or validation stopped first.
  func testCDDLValidateNoVerdict() async throws {
    let harness = try harness()
    // .regexp is off unless asked for.
    let pattern = #"word = tstr .regexp "[a-z]+""#
    let off = try await harness.call(
      "cddl_validate", ["hex": "63616263", "schema": .string(pattern)])
    XCTAssertFalse(off.isError)
    XCTAssertEqual(off.json?["valid"], false)
    XCTAssertEqual(off.json?["verdict"], "no verdict")
    XCTAssertEqual(off.json?["errors"]?.arrayValue?.first?["kind"], "unsupported")

    let on = try await harness.call(
      "cddl_validate", ["hex": "63616263", "schema": .string(pattern), "allowRegexp": true])
    XCTAssertEqual(on.json?["verdict"], "valid")
    let mismatch = try await harness.call(
      "cddl_validate", ["hex": "63414243", "schema": .string(pattern), "allowRegexp": true])
    XCTAssertEqual(mismatch.json?["verdict"], "invalid")

    // A rule that never ends reaches the work limit instead of hanging.
    let loop = try await harness.call("cddl_validate", ["hex": "00", "schema": "a = a"])
    XCTAssertEqual(loop.json?["valid"], false)
    XCTAssertEqual(loop.json?["verdict"], "no verdict")
    XCTAssertEqual(loop.json?["errors"]?.arrayValue?.first?["kind"], "resourceLimit")

    // A prelude name is a rule too.
    let prelude = try await harness.call(
      "cddl_validate", ["hex": "00", "schema": .string(pattern), "rule": "uint"])
    XCTAssertEqual(prelude.json?["verdict"], "valid")
  }

  func testCDDLValidateFailures() async throws {
    let harness = try harness()
    let syntax = try await harness.call("cddl_validate", ["hex": "00", "schema": "person = {"])
    XCTAssertTrue(syntax.isError)
    XCTAssertEqual(errorCode(syntax), "ERR_CDDL_SYNTAX")

    let rule = try await harness.call(
      "cddl_validate", ["hex": "00", "schema": .string(schema), "rule": "nobody"])
    XCTAssertEqual(errorCode(rule), "ERR_INVALID_ARGUMENTS")

    let missing = try await harness.call("cddl_validate", ["hex": "00"])
    XCTAssertEqual(errorCode(missing), "ERR_INVALID_ARGUMENTS")

    let malformed = try await harness.call(
      "cddl_validate", ["hex": "ff", "schema": .string(schema)])
    XCTAssertEqual(errorCode(malformed), "ERR_NOT_CBOR")
  }

  // MARK: cose_sign1

  func testCOSESign1Inspect() async throws {
    let harness = try harness()
    let outcome = try await harness.call("cose_sign1", ["hex": .string(signedCWT)])
    XCTAssertFalse(outcome.isError)
    let json = try XCTUnwrap(outcome.json)
    XCTAssertEqual(json["structure"], "COSE_Sign1")
    XCTAssertEqual(json["tagged"], true)
    XCTAssertEqual(json["algorithm"], "ES256")
    XCTAssertEqual(json["algorithmIsProtected"], true)
    XCTAssertEqual(json["payloadBytes"], 80)
    XCTAssertEqual(json["signatureBytes"], 64)
    XCTAssertEqual(json["verification"], "not requested")
    XCTAssertEqual(json["verified"], false)
    XCTAssertEqual(json["protected"], [["label": "1", "value": "-7"]])
  }

  func testCOSESign1Failures() async throws {
    let harness = try harness()
    let wrong = try await harness.call("cose_sign1", ["hex": "83010203"])
    XCTAssertTrue(wrong.isError)
    XCTAssertTrue(errorCode(wrong)?.hasPrefix("ERR_COSE_") == true, errorCode(wrong) ?? "nil")

    let mac0 = try await harness.call("cose_sign1", ["hex": "d18440a0f640"])
    XCTAssertEqual(errorCode(mac0), "ERR_COSE_UNSUPPORTED_STRUCTURE")

    let badKey = try await harness.call(
      "cose_sign1", ["hex": .string(signedCWT), "keyHex": "zz"])
    XCTAssertEqual(errorCode(badKey), "ERR_INVALID_ARGUMENTS")

    let notAKey = try await harness.call(
      "cose_sign1", ["hex": .string(signedCWT), "keyHex": "00"])
    XCTAssertTrue(errorCode(notAKey)?.hasPrefix("ERR_COSE_") == true, errorCode(notAKey) ?? "nil")
  }

  #if canImport(CryptoKit)
    func testCOSESign1VerifiesThePublishedCWT() async throws {
      let harness = try harness()
      let verified = try await harness.call(
        "cose_sign1", ["hex": .string(signedCWT), "keyHex": .string(key), "cwt": true])
      XCTAssertFalse(verified.isError)
      XCTAssertEqual(verified.json?["verification"], "verified")
      XCTAssertEqual(verified.json?["verified"], true)
      let claims = try XCTUnwrap(verified.json?["claims"]?.stringValue)
      XCTAssertTrue(claims.contains("coap://as.example.com"), claims)
      // The token expired in 2015.
      XCTAssertTrue(
        verified.json?["validity"]?.stringValue?.hasPrefix("expired") == true,
        verified.json?["validity"]?.stringValue ?? "nil")

      let tampered = signedCWT.replacingOccurrences(of: "656572696b77", with: "656672696b77")
      let invalid = try await harness.call(
        "cose_sign1", ["hex": .string(tampered), "keyHex": .string(key)])
      XCTAssertFalse(invalid.isError)
      XCTAssertEqual(invalid.json?["verification"], "invalid signature")
      XCTAssertEqual(invalid.json?["verified"], false)

      let wrongAAD = try await harness.call(
        "cose_sign1",
        ["hex": .string(signedCWT), "keyHex": .string(key), "externalAADHex": "01"])
      XCTAssertEqual(wrongAAD.json?["verified"], false)
    }
  #endif
}
