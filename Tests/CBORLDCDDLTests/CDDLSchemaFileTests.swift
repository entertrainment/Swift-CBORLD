import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// The CDDL this package ships in `Schemas/`, against bytes this package
/// produces.
///
/// The schema files are read from the repository by a path relative to this
/// source file (`#filePath`); they are not copied into test resources.
final class CDDLSchemaFileTests: XCTestCase {
  private func schemaSource(_ name: String) throws -> String {
    let url = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()  // CBORLDCDDLTests
      .deletingLastPathComponent()  // Tests
      .deletingLastPathComponent()  // package root
      .appendingPathComponent("Schemas")
      .appendingPathComponent(name)
    return try String(contentsOf: url, encoding: .utf8)
  }

  private let document: JSONValue = [
    "@context": [
      "type": "@type",
      "Note": "https://www.w3.org/ns/activitystreams#Note",
      "summary": "https://www.w3.org/ns/activitystreams#summary",
    ],
    "type": "Note",
    "summary": "CBOR-LD from Swift",
  ]

  func testShippedSchemasParse() throws {
    let current = try CDDLSchema(try schemaSource("cbor-ld-1.0.cddl"))
    XCTAssertEqual(current.ruleNames, ["cborld"])
    XCTAssertEqual(current.rootRuleName, "cborld")
    let legacy = try CDDLSchema(try schemaSource("cbor-ld-legacy-singleton.cddl"))
    XCTAssertEqual(legacy.ruleNames, ["cborld-legacy-singleton"])
  }

  func testEncoderOutputValidatesAgainstCBORLD1() async throws {
    let schema = try CDDLSchema(try schemaSource("cbor-ld-1.0.cddl"))
    let documents: [JSONValue] = [
      document,
      ["@context": ["foo": "ex:foo"], "foo": "bar"],
      ["@context": ["n": "ex:n"], "n": [1, 2.5, true, nil, ["nested": "x"]]],
      [:],
    ]
    for serializationMode in CBORLDSerializationMode.allCases {
      for document in documents {
        let bytes = try await CBORLDEncoder(serializationMode: serializationMode).encode(document)
        let item = try CBORItem.decode(bytes)
        XCTAssertEqual(item.tag, 51997)
        let result = schema.validate(item)
        XCTAssertTrue(result.isValid, "\(serializationMode): \(result.errors)")
        // The bytes are also not a legacy singleton envelope.
        let legacy = try CDDLSchema(try schemaSource("cbor-ld-legacy-singleton.cddl"))
        XCTAssertFalse(legacy.validate(item).isValid)
      }
    }
    // The synchronous registry-zero path produces the same envelope.
    let uncompressed = try CBORItem.decode(try CBORLD.encodeUncompressed(document))
    XCTAssertTrue(schema.validate(uncompressed).isValid)
    XCTAssertEqual(uncompressed[at: 0], nil)
    XCTAssertEqual(uncompressed.untagged[at: 0], 0)
  }

  func testWrongItemsDoNotValidateAgainstCBORLD1() async throws {
    let schema = try CDDLSchema(try schemaSource("cbor-ld-1.0.cddl"))
    let bytes = try await CBORLDEncoder().encode(document)
    let item = try CBORItem.decode(bytes)
    guard case .tagged(let tag, .array(let content)) = item, content.count == 2 else {
      return XCTFail("unexpected envelope shape")
    }
    XCTAssertEqual(tag, 51997)
    let payload = content[1]

    func errors(_ wrong: CBORItem) -> [String] {
      let result = schema.validate(wrong)
      XCTAssertFalse(result.isValid)
      return result.errors.map(\.description)
    }
    // Wrong tag, no tag, and a legacy tag.
    XCTAssertEqual(
      errors(.tagged(51998, .array(content))),
      ["(root): expected tag 51997, found a tag 51998 item [rule cborld]"])
    XCTAssertEqual(
      errors(.array(content)),
      ["(root): expected tag 51997, found an array of 2 items [rule cborld]"])
    XCTAssertFalse(schema.validate(.tagged(1280, payload)).isValid)
    // Content that is not [registry-entry-id, payload].
    XCTAssertEqual(
      errors(.tagged(51997, payload)).count, 1)
    XCTAssertEqual(
      errors(.tagged(51997, [0])),
      [
        "(root): the array has 1 item but the group needs more; next expected: any [rule cborld]"
      ])
    XCTAssertEqual(
      errors(.tagged(51997, [0, payload, 1])),
      ["/2: unexpected item: the array has 3 items but the group allows only 2 [rule cborld]"])
    // A registry entry id that is negative, too large, or not an integer.
    XCTAssertEqual(
      errors(.tagged(51997, [-1, payload])),
      ["/0: expected a value in 0 .. 9007199254740991, found integer -1 [rule cborld]"])
    XCTAssertFalse(schema.validate(.tagged(51997, [9_007_199_254_740_992, payload])).isValid)
    XCTAssertTrue(schema.validate(.tagged(51997, [9_007_199_254_740_991, payload])).isValid)
    XCTAssertFalse(schema.validate(.tagged(51997, ["0", payload])).isValid)
    XCTAssertFalse(schema.validate(.tagged(51997, [0.0, payload])).isValid)
    // Truncating the encoder's bytes is caught by the decoder, before CDDL.
    XCTAssertThrowsError(try CBORItem.decode(bytes.dropLast()))
  }

  func testLegacySingletonOutputValidates() async throws {
    let schema = try CDDLSchema(try schemaSource("cbor-ld-legacy-singleton.cddl"))
    let bytes = try await CBORLDEncoder(format: .legacySingleton).encode(document)
    let item = try CBORItem.decode(bytes)
    let tag = try XCTUnwrap(item.tag)
    XCTAssertTrue(tag == 1280 || tag == 1281, "tag \(tag)")
    XCTAssertTrue(schema.validate(item).isValid)
    // Both tags the schema names, and neither neighbor.
    XCTAssertTrue(schema.validate(.tagged(1280, ["a": 1])).isValid)
    XCTAssertTrue(schema.validate(.tagged(1281, ["a": 1])).isValid)
    XCTAssertFalse(schema.validate(.tagged(1279, ["a": 1])).isValid)
    XCTAssertFalse(schema.validate(.tagged(1282, ["a": 1])).isValid)
    XCTAssertFalse(schema.validate(["a": 1]).isValid)
    // It is not a CBOR-LD 1.0 envelope.
    let current = try CDDLSchema(try schemaSource("cbor-ld-1.0.cddl"))
    XCTAssertFalse(current.validate(item).isValid)
  }
}
