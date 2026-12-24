import XCTest

@testable import CBORLD

/// A compressed payload is a map or an array of maps. The JavaScript, Rust and
/// Python processors reject everything else too.
final class PayloadStructureTests: XCTestCase {
  func testCompressedPayloadsThatAreNotDocumentsAreRejected() async throws {
    let prepared = try CBORLDPreparedDecoder()
    // 0, null, true, "a", h'ff', 1.5, [1], [[{}]] and [{}, 1].
    for payload in ["00", "f6", "f5", "6161", "41ff", "f93e00", "8101", "8181a0", "82a001"] {
      // CBOR-LD 1.0, the legacy range and the legacy singleton.
      for envelope in ["d9cb1d8201", "d90601", "d90501"] {
        let bytes = Data(hexString: envelope + payload)
        await assertInvalidPayload(envelope + payload) { try await CBORLD.decode(bytes) }
        await assertInvalidPayload(envelope + payload) { try await prepared.decode(bytes) }
      }
    }
  }

  func testEmptyAndMapPayloadsStillDecode() async throws {
    let prepared = try CBORLDPreparedDecoder()
    for (payload, document) in [
      ("a0", [:]), ("80", []), ("82a0a0", [[:], [:]]),
    ] as [(String, JSONValue)] {
      let bytes = Data(hexString: "d9cb1d8201" + payload)
      let decoded = try await CBORLD.decode(bytes)
      let preparedDecoded = try await prepared.decode(bytes)
      XCTAssertEqual(decoded, document)
      XCTAssertEqual(preparedDecoded, document)
    }
  }

  func testValuesThatAreNotDocumentsAreNotCompressed() async throws {
    let prepared = try CBORLDPreparedEncoder()
    for document in [0, nil, true, "a", 1.5, [1], [[[:]]], [[:], 1]] as [JSONValue] {
      for encode in [
        { try await CBORLD.encode(document, options: .init(registryEntryID: 1)) },
        { try await CBORLD.encode(document, options: .init(format: .legacySingleton)) },
        { try await prepared.encode(document) },
      ] as [() async throws -> Data] {
        do {
          let bytes = try await encode()
          XCTFail("\(document) was encoded as \(bytes.hexString)")
        } catch let error as CBORLDError {
          XCTAssertEqual(error.code, .invalidInput)
        }
      }
    }
  }

  /// Registry entry zero is plain CBOR: nothing is converted, so any JSON value
  /// is accepted, as in the other processors.
  func testUncompressedValuesAreUnchanged() async throws {
    for document in [0, nil, "a", [1]] as [JSONValue] {
      let bytes = try await CBORLD.encode(document, options: .init(registryEntryID: 0))
      let decoded = try await CBORLD.decode(bytes)
      XCTAssertEqual(decoded, document)
    }
  }

  private func assertInvalidPayload(
    _ label: String, _ decode: () async throws -> JSONValue
  ) async {
    do {
      let document = try await decode()
      XCTFail("\(label) decoded as \(document)")
    } catch let error as CBORLDError {
      XCTAssertEqual(error.code, .notCBORLD, label)
      XCTAssertEqual(error.specificationCode, .invalidPayloadStructure, label)
    } catch {
      XCTFail("\(label): \(error)")
    }
  }
}
