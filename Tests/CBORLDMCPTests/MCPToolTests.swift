import CBORLD
import Foundation
import XCTest

@testable import CBORLDMCP

final class MCPToolTests: XCTestCase {
  // MARK: cborld_inspect

  func testInspectDescribesAnEnvelopeWithoutContexts() async throws {
    let harness = try Harness()
    let bytes = try await Fixture.encoded()
    let expected = try CBORLD.inspect(bytes, configuration: .untrustedCompatible)

    let outcome = try await harness.call("cborld_inspect", ["hex": .string(Fixture.hex(bytes))])
    XCTAssertFalse(outcome.isError)
    XCTAssertEqual(
      outcome.json,
      [
        "format": "cbor-ld-1.0",
        "registryEntry": 1,
        "compressed": true,
        "byteCount": .integer(Int64(bytes.count)),
        "transportDigest": .string(expected.transportDigest.description),
        "payload": .string(expected.payloadDescription),
      ])
    XCTAssertEqual(outcome.result["structuredContent"], outcome.json)

    // The same bytes in every text form.
    for arguments: JSONValue in [
      ["base64": .string(bytes.base64EncodedString())],
      ["hex": .string("0x" + Fixture.hex(bytes).uppercased() + "\n")],
      [
        "base64": .string(
          bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""))
      ],
    ] {
      let other = try await harness.call("cborld_inspect", arguments)
      XCTAssertEqual(other.json, outcome.json)
    }
  }

  func testInspectFailuresAreResultsWithTheLibraryCode() async throws {
    let harness = try Harness()
    let notCBORLD = try await harness.call("cborld_inspect", ["hex": "a10102"])
    XCTAssertTrue(notCBORLD.isError)
    XCTAssertEqual(notCBORLD.errorCode, CBORLDErrorCode.notCBORLD.rawValue)
    XCTAssertEqual(notCBORLD.errorMessage, "CBOR-LD data must begin with a recognized CBOR tag.")
    XCTAssertEqual(notCBORLD.result["structuredContent"], notCBORLD.json)

    let truncated = try await harness.call("cborld_inspect", ["hex": "d9cb1d82"])
    XCTAssertTrue(truncated.isError)
    XCTAssertEqual(truncated.errorCode, "ERR_NOT_CBORLD")
    XCTAssertNotNil(truncated.json?["error"]?["diagnostic"]?.stringValue)
  }

  func testByteInputMistakesAreInvalidArguments() async throws {
    let harness = try Harness()
    let cases: [(JSONValue, String)] = [
      ([:], "exactly one of hex, base64, or path"),
      (["hex": "d9cb", "base64": "2cs="], "not hex and base64"),
      (["hex": "abc"], "odd number of digits"),
      (["hex": "zz"], "not hexadecimal"),
      (["base64": "****"], "not valid base64"),
      (["base64": "a"], "not valid base64"),
      (["hex": 5], "arguments.hex must be string, not integer"),
      (["hex": "00", "format": "x"], "unknown property \"format\""),
      (["hex": "00", "policy": "lenient"], "arguments.policy must be one of"),
    ]
    for (arguments, fragment) in cases {
      let outcome = try await harness.call("cborld_inspect", arguments)
      XCTAssertTrue(outcome.isError, "\(arguments)")
      XCTAssertEqual(outcome.errorCode, "ERR_INVALID_ARGUMENTS", "\(arguments)")
      XCTAssertTrue(
        outcome.errorMessage?.contains(fragment) ?? false,
        "\(outcome.errorMessage ?? "") does not mention \(fragment)")
    }
  }

  // MARK: cborld_decode

  func testDecodeRestoresTheDocumentFromInlineContexts() async throws {
    let harness = try Harness()
    let bytes = try await Fixture.encoded()
    let outcome = try await harness.call(
      "cborld_decode", ["hex": .string(Fixture.hex(bytes)), "contexts": Fixture.contexts])
    XCTAssertFalse(outcome.isError, outcome.texts.first ?? "")
    XCTAssertEqual(outcome.json, ["document": Fixture.document()])

    // With a matching pin and pins required.
    let pin = try CBORLD.contextFingerprint(of: Fixture.context).description
    let pinned = try await harness.call(
      "cborld_decode",
      [
        "base64": .string(bytes.base64EncodedString()), "contexts": Fixture.contexts,
        "contextPins": [Fixture.contextURL: .string(pin)], "requirePins": true,
        "policy": "untrusted",
      ])
    XCTAssertEqual(pinned.json, ["document": Fixture.document()])

    // Registry entry 0 needs no contexts.
    let plain = try CBORLD.encodeUncompressed(["b": 1, "aa": [true, .null, "x"]])
    let uncompressed = try await harness.call(
      "cborld_decode", ["hex": .string(Fixture.hex(plain))])
    XCTAssertEqual(uncompressed.json, ["document": ["b": 1, "aa": [true, .null, "x"]]])
  }

  func testDecodeNeverFetchesAMissingContext() async throws {
    let harness = try Harness()
    let bytes = try await Fixture.encoded()
    for arguments: JSONValue in [
      ["hex": .string(Fixture.hex(bytes))],
      ["hex": .string(Fixture.hex(bytes)), "contexts": ["https://example.com/other": [:]]],
    ] {
      let outcome = try await harness.call("cborld_decode", arguments)
      XCTAssertTrue(outcome.isError)
      XCTAssertEqual(outcome.errorCode, CBORLDErrorCode.unknownContext.rawValue)
      XCTAssertTrue(outcome.errorMessage?.contains(Fixture.contextURL) ?? false)
    }
  }

  func testDecodeEnforcesPins() async throws {
    let harness = try Harness()
    let hex = Fixture.hex(try await Fixture.encoded())
    let zeros = String(repeating: "0", count: 64)

    let mismatch = try await harness.call(
      "cborld_decode",
      [
        "hex": .string(hex), "contexts": Fixture.contexts,
        "contextPins": [Fixture.contextURL: .string("sha2-256:context-document:v1:\(zeros)")],
      ])
    XCTAssertEqual(mismatch.errorCode, CBORLDErrorCode.integrityMismatch.rawValue)

    let unpinned = try await harness.call(
      "cborld_decode", ["hex": .string(hex), "contexts": Fixture.contexts, "requirePins": true])
    XCTAssertEqual(unpinned.errorCode, CBORLDErrorCode.unpinnedContext.rawValue)

    let wrongDomain = try await harness.call(
      "cborld_decode",
      [
        "hex": .string(hex), "contexts": Fixture.contexts,
        "contextPins": [Fixture.contextURL: .string("sha2-256:encoded-bytes:v1:\(zeros)")],
      ])
    XCTAssertEqual(wrongDomain.errorCode, "ERR_INVALID_ARGUMENTS")

    let notADigest = try await harness.call(
      "cborld_decode",
      [
        "hex": .string(hex), "contexts": Fixture.contexts,
        "contextPins": [Fixture.contextURL: "abc"],
      ])
    XCTAssertEqual(notADigest.errorCode, "ERR_INVALID_ARGUMENTS")

    let shortDigest = try await harness.call(
      "cborld_decode",
      [
        "hex": .string(hex), "contexts": Fixture.contexts,
        "contextPins": [Fixture.contextURL: "sha2-256:context-document:v1:00"],
      ])
    XCTAssertEqual(shortDigest.errorCode, CBORLDErrorCode.invalidDigest.rawValue)

    let badContexts = try await harness.call(
      "cborld_decode", ["hex": .string(hex), "contexts": [Fixture.contextURL: "a string"]])
    XCTAssertEqual(badContexts.errorCode, "ERR_INVALID_ARGUMENTS")
  }

  func testDecodeAppliesTheUntrustedPolicyByDefault() async throws {
    let harness = try Harness()
    // Registry entry 0 holding an indefinite-length map {"a": 1}.
    let indefinite = "d9cb1d8200bf616101ff"
    let rejected = try await harness.call("cborld_decode", ["hex": .string(indefinite)])
    XCTAssertTrue(rejected.isError)
    XCTAssertEqual(rejected.errorCode, "ERR_NOT_CBORLD")
    XCTAssertTrue(rejected.errorMessage?.contains("Indefinite-length") ?? false)

    let explicit = try await harness.call(
      "cborld_decode", ["hex": .string(indefinite), "policy": "untrusted"])
    XCTAssertTrue(explicit.isError)

    let permissive = try await harness.call(
      "cborld_decode", ["hex": .string(indefinite), "policy": "permissive"])
    XCTAssertEqual(permissive.json, ["document": ["a": 1]])

    // A non-preferred integer width is acceptable until determinism is required.
    let wide = "d9cb1d8200a161611801"
    let compatible = try await harness.call("cborld_decode", ["hex": .string(wide)])
    XCTAssertEqual(compatible.json, ["document": ["a": 1]])
    let deterministic = try await harness.call(
      "cborld_decode", ["hex": .string(wide), "policy": "untrusted-deterministic"])
    XCTAssertTrue(deterministic.isError)
    XCTAssertTrue(deterministic.errorCode?.hasPrefix("ERR_") ?? false)
  }

  // MARK: cborld_encode

  func testEncodeMatchesTheLibraryInEveryOutputForm() async throws {
    let harness = try Harness()
    let expected = try await Fixture.encoded()

    let hex = try await harness.call(
      "cborld_encode", ["document": Fixture.document(), "contexts": Fixture.contexts])
    XCTAssertFalse(hex.isError, hex.texts.first ?? "")
    XCTAssertEqual(
      hex.json,
      [
        "hex": .string(Fixture.hex(expected)),
        "byteCount": .integer(Int64(expected.count)),
        "transportDigest": .string(CBORLD.transportDigest(of: expected).description),
        "registryEntry": 1,
        "mode": "compatibility",
      ])

    let base64 = try await harness.call(
      "cborld_encode",
      ["document": Fixture.document(), "contexts": Fixture.contexts, "output": "base64"])
    XCTAssertEqual(base64.json?["base64"], .string(expected.base64EncodedString()))
    XCTAssertNil(base64.json?["hex"])

    let keys: JSONValue = ["b": 1, "aa": 2]
    for mode in CBORLDSerializationMode.allCases {
      let outcome = try await harness.call(
        "cborld_encode",
        ["document": keys, "registryEntry": 0, "mode": .string(mode.rawValue)])
      XCTAssertEqual(
        outcome.json?["hex"],
        .string(Fixture.hex(try CBORLD.encodeUncompressed(keys, serializationMode: mode))),
        mode.rawValue)
      XCTAssertEqual(outcome.json?["registryEntry"], 0)
      XCTAssertEqual(outcome.json?["mode"], .string(mode.rawValue))
    }
  }

  func testEncodeWithACustomRegistryEntry() async throws {
    let harness = try Harness()
    let entry: JSONValue = ["id": 100, "processingModel": ["semanticCompression": false]]
    let outcome = try await harness.call(
      "cborld_encode",
      [
        "document": Fixture.document(), "contexts": Fixture.contexts, "registryEntry": 100,
        "registryEntries": [entry],
      ])
    let hex = try XCTUnwrap(outcome.json?["hex"]?.stringValue, outcome.texts.first ?? "")
    XCTAssertTrue(hex.hasPrefix("d9cb1d821864"), hex)

    let decoded = try await harness.call(
      "cborld_decode",
      ["hex": .string(hex), "contexts": Fixture.contexts, "registryEntries": [entry]])
    XCTAssertEqual(decoded.json, ["document": Fixture.document()])

    let missingEntry = try await harness.call(
      "cborld_encode",
      ["document": Fixture.document(), "contexts": Fixture.contexts, "registryEntry": 100])
    XCTAssertEqual(missingEntry.errorCode, CBORLDErrorCode.noTypeTable.rawValue)

    let duplicate = try await harness.call(
      "cborld_encode",
      [
        "document": Fixture.document(), "contexts": Fixture.contexts, "registryEntry": 100,
        "registryEntries": [entry, entry],
      ])
    XCTAssertEqual(duplicate.errorCode, "ERR_INVALID_ARGUMENTS")

    let malformed = try await harness.call(
      "cborld_encode",
      [
        "document": Fixture.document(), "contexts": Fixture.contexts,
        "registryEntries": [["processingModel": [:]]],
      ])
    XCTAssertEqual(malformed.errorCode, CBORLDErrorCode.invalidRegistryEntry.rawValue)
  }

  func testEncodeFailures() async throws {
    let harness = try Harness()
    let missingContext = try await harness.call("cborld_encode", ["document": Fixture.document()])
    XCTAssertTrue(missingContext.isError)
    XCTAssertEqual(missingContext.errorCode, CBORLDErrorCode.unknownContext.rawValue)

    let unpinned = try await harness.call(
      "cborld_encode",
      ["document": Fixture.document(), "contexts": Fixture.contexts, "requirePins": true])
    XCTAssertEqual(unpinned.errorCode, CBORLDErrorCode.unpinnedContext.rawValue)

    let cases: [(JSONValue, String)] = [
      (["contexts": Fixture.contexts], "missing the required property \"document\""),
      (["document": "text"], "arguments.document must be object or array, not string"),
      (["document": [:], "mode": "fastest"], "arguments.mode must be one of"),
      (["document": [:], "registryEntry": -1], "arguments.registryEntry must be at least 0"),
      (["document": [:], "registryEntry": 1.5], "arguments.registryEntry must be integer"),
      (["document": [:], "output": "binary"], "arguments.output must be one of"),
      (["document": [:], "outputPath": "/tmp/out.cborld"], "unknown property \"outputPath\""),
      (["document": [:], "includeManifest": "yes"], "arguments.includeManifest must be boolean"),
    ]
    for (arguments, fragment) in cases {
      let outcome = try await harness.call("cborld_encode", arguments)
      XCTAssertTrue(outcome.isError, "\(arguments)")
      XCTAssertEqual(outcome.errorCode, "ERR_INVALID_ARGUMENTS", "\(arguments)")
      XCTAssertTrue(
        outcome.errorMessage?.contains(fragment) ?? false,
        "\(outcome.errorMessage ?? "") does not mention \(fragment)")
    }
  }

  // MARK: cborld_digest

  func testDigestMatchesTheLibraryForEveryKindAndAlgorithm() async throws {
    let harness = try Harness()
    let bytes = try await Fixture.encoded()

    for (name, algorithm): (String, CBORLDHashAlgorithm) in [
      ("sha256", .sha256), ("sha384", .sha384), ("sha512", .sha512), ("sha2-512", .sha512),
    ] {
      let expected = CBORLD.transportDigest(of: bytes, algorithm: algorithm)
      let outcome = try await harness.call(
        "cborld_digest", ["hex": .string(Fixture.hex(bytes)), "algorithm": .string(name)])
      XCTAssertEqual(
        outcome.json,
        [
          "digest": .string(expected.description), "kind": "transport",
          "algorithm": .string(algorithm.rawValue), "hex": .string(expected.hex),
        ], name)
    }

    let defaults = try await harness.call(
      "cborld_digest", ["base64": .string(bytes.base64EncodedString())])
    XCTAssertEqual(
      defaults.json?["digest"], .string(CBORLD.transportDigest(of: bytes).description))

    let structure = try await harness.call(
      "cborld_digest", ["kind": "structure", "document": Fixture.document()])
    XCTAssertEqual(
      structure.json?["digest"],
      .string(try CBORLD.structuralFingerprint(of: Fixture.document()).description))

    // Any JSON value has a structural fingerprint, not only objects.
    let scalar = try await harness.call("cborld_digest", ["kind": "structure", "document": 7])
    XCTAssertEqual(
      scalar.json?["digest"], .string(try CBORLD.structuralFingerprint(of: 7).description))

    let context = try await harness.call(
      "cborld_digest",
      ["kind": "context", "document": Fixture.context, "algorithm": "sha384"])
    XCTAssertEqual(
      context.json?["digest"],
      .string(try CBORLD.contextFingerprint(of: Fixture.context, algorithm: .sha384).description))
  }

  func testDigestFailures() async throws {
    let harness = try Harness()
    let cases: [(JSONValue, String)] = [
      ([:], "exactly one of hex, base64, or path"),
      (["document": [:]], "A transport digest hashes bytes"),
      (["kind": "structure"], "needs exactly one of document or path"),
      (["kind": "structure", "hex": "00"], "fingerprints JSON"),
      (
        ["kind": "context", "document": [:], "path": "/tmp/x.json"],
        "exactly one of document or path"
      ),
      (["kind": "signature", "hex": "00"], "arguments.kind must be one of"),
      (["hex": "00", "algorithm": "md5"], "arguments.algorithm must be one of"),
    ]
    for (arguments, fragment) in cases {
      let outcome = try await harness.call("cborld_digest", arguments)
      XCTAssertTrue(outcome.isError, "\(arguments)")
      XCTAssertEqual(outcome.errorCode, "ERR_INVALID_ARGUMENTS", "\(arguments)")
      XCTAssertTrue(
        outcome.errorMessage?.contains(fragment) ?? false,
        "\(outcome.errorMessage ?? "") does not mention \(fragment)")
    }
  }

  // MARK: cborld_verify

  func testVerifyReportsEveryCheck() async throws {
    let harness = try Harness()
    let bytes = try await Fixture.encoded()
    let transport = CBORLD.transportDigest(of: bytes).description
    let structure = try CBORLD.structuralFingerprint(of: Fixture.document()).description
    let pin = try CBORLD.contextFingerprint(of: Fixture.context).description

    let outcome = try await harness.call(
      "cborld_verify",
      [
        "hex": .string(Fixture.hex(bytes)), "transport": .string(transport),
        "structure": .string(structure), "contexts": Fixture.contexts,
        "contextPins": [Fixture.contextURL: .string(pin)], "requirePins": true,
      ])
    XCTAssertFalse(outcome.isError, outcome.texts.first ?? "")
    XCTAssertEqual(outcome.json?["valid"], true)
    let checks = try XCTUnwrap(outcome.json?["checks"]?.arrayValue)
    func status(_ kind: String) -> JSONValue? {
      checks.first { $0["kind"] == .string(kind) }?["status"]
    }
    XCTAssertEqual(status("envelope"), "verified")
    XCTAssertEqual(status("transport-digest"), "verified")
    XCTAssertEqual(status("structural-fingerprint"), "verified")
    XCTAssertEqual(status("context-document"), "verified")
    XCTAssertEqual(outcome.json?["inspection"]?["transportDigest"], .string(transport))
    XCTAssertNil(outcome.json?["inspection"]?["payload"])
    XCTAssertNotNil(outcome.json?["warnings"]?.arrayValue)
  }

  func testAMismatchIsAReportNotAnError() async throws {
    let harness = try Harness()
    let bytes = try await Fixture.encoded()
    let wrong = CBORLD.transportDigest(of: Data("other".utf8)).description
    let outcome = try await harness.call(
      "cborld_verify", ["hex": .string(Fixture.hex(bytes)), "transport": .string(wrong)])
    XCTAssertFalse(outcome.isError)
    XCTAssertEqual(outcome.json?["valid"], false)
    let check = try XCTUnwrap(
      outcome.json?["checks"]?.arrayValue?.first { $0["kind"] == "transport-digest" })
    XCTAssertEqual(check["status"], "mismatch")
    XCTAssertEqual(check["expectedDigest"], .string(wrong))
    XCTAssertEqual(
      check["observedDigest"], .string(CBORLD.transportDigest(of: bytes).description))

    // Every report checks that the document decodes, as `cborld verify` does,
    // so a compressed document without its contexts is not valid.
    let undecodable = try await harness.call(
      "cborld_verify",
      [
        "hex": .string(Fixture.hex(bytes)),
        "transport": .string(CBORLD.transportDigest(of: bytes).description),
      ])
    XCTAssertFalse(undecodable.isError)
    XCTAssertEqual(undecodable.json?["valid"], false)
    let decoding = try XCTUnwrap(
      undecodable.json?["checks"]?.arrayValue?.first { $0["kind"] == "document-decoding" })
    XCTAssertEqual(decoding["status"], "invalid")
    XCTAssertTrue(decoding["message"]?.stringValue?.contains("ERR_UNKNOWN_CONTEXT") ?? false)

    // Bytes that are not CBOR-LD are also reported, check by check.
    let garbage = try await harness.call(
      "cborld_verify", ["hex": "0102", "transport": .string(wrong)])
    XCTAssertFalse(garbage.isError)
    XCTAssertEqual(garbage.json?["valid"], false)

    // A supplied context without a pin fails the report when pins are required.
    let unpinned = try await harness.call(
      "cborld_verify",
      [
        "hex": .string(Fixture.hex(bytes)),
        "transport": .string(CBORLD.transportDigest(of: bytes).description),
        "contexts": Fixture.contexts, "requirePins": true,
      ])
    XCTAssertEqual(unpinned.json?["valid"], false)
    XCTAssertTrue(
      unpinned.json?["checks"]?.arrayValue?.contains {
        $0["subject"] == .string(Fixture.contextURL) && $0["status"] == "invalid"
      } ?? false)
  }

  func testVerifyAgainstAManifestFromEncode() async throws {
    let harness = try Harness()
    let encoded = try await harness.call(
      "cborld_encode",
      ["document": Fixture.document(), "contexts": Fixture.contexts, "includeManifest": true])
    let hex = try XCTUnwrap(encoded.json?["hex"]?.stringValue)
    let manifest = try XCTUnwrap(encoded.json?["manifest"])
    XCTAssertEqual(manifest["envelope"]?["registryEntryID"], 1)
    XCTAssertEqual(manifest["declaredSerializationMode"], "compatibility")

    let valid = try await harness.call(
      "cborld_verify",
      [
        "hex": .string(hex), "manifest": manifest, "contexts": Fixture.contexts,
        "requirePins": true,
      ])
    XCTAssertFalse(valid.isError, valid.texts.first ?? "")
    XCTAssertEqual(valid.json?["valid"], true, valid.texts.first ?? "")

    // The same manifest does not vouch for different bytes.
    let other = Fixture.hex(try await Fixture.encoded(Fixture.document("Tampered")))
    let invalid = try await harness.call(
      "cborld_verify",
      ["hex": .string(other), "manifest": manifest, "contexts": Fixture.contexts])
    XCTAssertFalse(invalid.isError)
    XCTAssertEqual(invalid.json?["valid"], false)
  }

  func testVerifyFailures() async throws {
    let harness = try Harness()
    let hex = Fixture.hex(try await Fixture.encoded())
    let transport = CBORLD.transportDigest(of: Data()).description

    let nothing = try await harness.call("cborld_verify", ["hex": .string(hex)])
    XCTAssertEqual(nothing.errorCode, "ERR_INVALID_ARGUMENTS")
    XCTAssertTrue(nothing.errorMessage?.contains("to verify against") ?? false)

    let notADigest = try await harness.call(
      "cborld_verify", ["hex": .string(hex), "transport": "deadbeef"])
    XCTAssertEqual(notADigest.errorCode, "ERR_INVALID_ARGUMENTS")
    XCTAssertTrue(notADigest.errorMessage?.contains("transport is not a digest") ?? false)

    let both = try await harness.call(
      "cborld_verify",
      ["hex": .string(hex), "transport": .string(transport), "manifest": ["formatVersion": 1]])
    XCTAssertEqual(both.errorCode, "ERR_INVALID_ARGUMENTS")

    let badManifest = try await harness.call(
      "cborld_verify", ["hex": .string(hex), "manifest": ["formatVersion": 1]])
    XCTAssertTrue(badManifest.isError)
    XCTAssertEqual(badManifest.errorCode, CBORLDErrorCode.invalidManifest.rawValue)

    let noBytes = try await harness.call("cborld_verify", ["transport": .string(transport)])
    XCTAssertEqual(noBytes.errorCode, "ERR_INVALID_ARGUMENTS")

    let wrongType = try await harness.call(
      "cborld_verify", ["hex": .string(hex), "transport": ["sha2-256": "00"]])
    XCTAssertEqual(wrongType.errorCode, "ERR_INVALID_ARGUMENTS")
  }

  // MARK: cbor_decode

  func testCBORDecodeRendersEveryKindOfItem() async throws {
    let harness = try Harness()
    let item: CBORItem = .array([
      .unsigned(0),
      .unsigned(9_007_199_254_740_991),
      .unsigned(9_007_199_254_740_992),
      .unsigned(.max),
      .negative(0),
      .negative(9_007_199_254_740_990),
      .negative(9_007_199_254_740_991),
      .negative(.max),
      .bytes(Data([0xDE, 0xAD, 0xBE, 0xEF])),
      .bytes(Data()),
      .text("héllo \"quoted\""),
      .map([
        CBORItemPair(key: .unsigned(1), value: .text("one")),
        CBORItemPair(key: .text("k"), value: .array([])),
        CBORItemPair(key: .bytes(Data([0x01])), value: .null),
        CBORItemPair(key: .array([.bool(true)]), value: .map([])),
      ]),
      .tagged(51_997, .text("x")),
      .tagged(.max, .tagged(1, .unsigned(2))),
      .bool(true),
      .bool(false),
      .null,
      .undefined,
      .simple(42),
      .float(CBORFloat(1.5)),
      .float(CBORFloat(bits: 0x3FC0_0000, width: .single)!),
      .float(CBORFloat(0.1)),
      .float(CBORFloat(bits: 0x8000, width: .half)!),
      .float(CBORFloat(Double.nan)),
      .float(CBORFloat(bits: 0x7FF8_0000_0000_0001, width: .double)!),
      .float(CBORFloat(Double.infinity)),
      .float(CBORFloat(-Double.infinity)),
    ])
    let bytes = try item.encoded()
    let outcome = try await harness.call("cbor_decode", ["hex": .string(Fixture.hex(bytes))])
    XCTAssertFalse(outcome.isError, outcome.texts.first ?? "")
    XCTAssertEqual(outcome.json?["byteCount"], .integer(Int64(bytes.count)))
    let expected: JSONValue = [
      0,
      9_007_199_254_740_991,
      ["int": "9007199254740992"],
      ["int": "18446744073709551615"],
      -1,
      -9_007_199_254_740_991,
      ["int": "-9007199254740992"],
      ["int": "-18446744073709551616"],
      ["bytes": "deadbeef"],
      ["bytes": ""],
      "héllo \"quoted\"",
      ["map": [[1, "one"], ["k", []], [["bytes": "01"], .null], [[true], ["map": []]]]],
      ["tag": 51_997, "value": "x"],
      ["tag": "18446744073709551615", "value": ["tag": 1, "value": 2]],
      true,
      false,
      .null,
      ["undefined": true],
      ["simple": 42],
      ["float": 1.5, "width": 16, "bits": "3e00"],
      ["float": 1.5, "width": 32, "bits": "3fc00000"],
      ["float": 0.1, "width": 64, "bits": "3fb999999999999a"],
      ["float": -0.0, "width": 16, "bits": "8000"],
      ["float": "NaN", "width": 16, "bits": "7e00"],
      ["float": "NaN", "width": 64, "bits": "7ff8000000000001"],
      ["float": "Infinity", "width": 16, "bits": "7c00"],
      ["float": "-Infinity", "width": 16, "bits": "fc00"],
    ]
    XCTAssertEqual(outcome.json?["item"], expected)
    XCTAssertEqual(outcome.result["structuredContent"], outcome.json)
    // JSON has no way to mark -0.0 apart from 0 in every reader; the bits do.
    XCTAssertTrue(outcome.texts[0].contains("\"bits\":\"8000\""))
  }

  func testCBORDecodeReadsACBORLDEnvelopeAndSequences() async throws {
    let harness = try Harness()
    let envelope = try CBORLD.encodeUncompressed(["a": 1])
    let outcome = try await harness.call(
      "cbor_decode", ["base64": .string(envelope.base64EncodedString())])
    XCTAssertEqual(
      outcome.json?["item"], ["tag": 51_997, "value": [0, ["map": [["a", 1]]]]])

    let sequence = try await harness.call(
      "cbor_decode", ["hex": "01 6161 f6", "sequence": true])
    XCTAssertEqual(sequence.json, ["byteCount": 4, "items": [1, "a", .null]])
    let empty = try await harness.call("cbor_decode", ["hex": "", "sequence": true])
    XCTAssertEqual(empty.json, ["byteCount": 0, "items": []])
  }

  func testCBORDecodeFailures() async throws {
    let harness = try Harness()
    for (hex, code) in [
      ("1901", "ERR_NOT_CBOR"),  // truncated argument
      ("0102", "ERR_NOT_CBOR"),  // trailing bytes
      ("", "ERR_NOT_CBOR"),  // no item
      ("a2010201", "ERR_NOT_CBOR"),  // map runs past the end
      ("62c328", "ERR_NOT_CBOR"),  // text that is not UTF-8
      (String(repeating: "81", count: 80) + "00", "ERR_RESOURCE_LIMIT"),  // too deep
    ] {
      let outcome = try await harness.call("cbor_decode", ["hex": .string(hex)])
      XCTAssertTrue(outcome.isError, hex)
      XCTAssertEqual(outcome.errorCode, code, hex)
    }

    // Duplicate keys and indefinite lengths need the permissive policy.
    for hex in ["a201020103", "9f0102ff"] {
      let rejected = try await harness.call("cbor_decode", ["hex": .string(hex)])
      XCTAssertTrue(rejected.isError, hex)
      let accepted = try await harness.call(
        "cbor_decode", ["hex": .string(hex), "policy": "permissive"])
      XCTAssertFalse(accepted.isError, hex)
    }
    let duplicates = try await harness.call(
      "cbor_decode", ["hex": "a201020103", "policy": "permissive"])
    XCTAssertEqual(duplicates.json?["item"], ["map": [[1, 2], [1, 3]]])

    // This tool has no deterministic policy, so the schema refuses it.
    let policy = try await harness.call(
      "cbor_decode", ["hex": "01", "policy": "untrusted-deterministic"])
    XCTAssertEqual(policy.errorCode, "ERR_INVALID_ARGUMENTS")
    let sequence = try await harness.call("cbor_decode", ["hex": "01", "sequence": 1])
    XCTAssertEqual(sequence.errorCode, "ERR_INVALID_ARGUMENTS")
  }
}
