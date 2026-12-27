import CBORLD
import Foundation
import XCTest

@testable import CBORLDDiagnostic

/// The byte-level functions must accept and reject exactly what
/// `CBORItem.decode` does.
final class AgreementTests: XCTestCase {
  /// Input that is not well-formed, copied from
  /// `Tests/CBORLDTests/CBORItemTests.swift` (RFC 8949 Appendix F and more).
  static let malformed = [
    // End of input in a head.
    "18", "19", "1a", "1b", "1901", "1a0102", "1b01020304050607", "38", "58", "78", "98",
    "9a01ff00", "b8", "d8", "f8", "f900", "fa0000", "fb000000",
    // Definite-length strings with short data.
    "41", "61", "5affffffff00", "5bffffffffffffffff010203", "7affffffff00",
    "7b7fffffffffffffff010203",
    // Definite-length maps and arrays not closed with enough items.
    "81", "818181818181818181", "8200", "a1", "a20102", "a100", "a2000000",
    // Tag without content.
    "c0",
    // Indefinite-length strings not closed by a break.
    "5f4100", "7f6100",
    // Indefinite-length maps and arrays not closed by a break.
    "9f", "9f0102", "bf", "bf01020102", "819f", "9f8000", "9f9f9f9f9fffffffff",
    "9f819f819f9fffffff",
    // Reserved additional information.
    "1c", "1d", "1e", "3c", "3d", "3e", "5c", "5d", "5e", "7c", "7d", "7e", "9c", "9d", "9e",
    "bc", "bd", "be", "dc", "dd", "de", "fc", "fd", "fe",
    // Reserved two-byte encodings of simple values.
    "f800", "f801", "f818", "f81f",
    // Indefinite-length string chunks not of the correct type.
    "5f00ff", "5f21ff", "5f6100ff", "5f80ff", "5fa0ff", "5fc000ff", "5fe0ff", "7f4100ff",
    // Indefinite-length string chunks not definite length.
    "5f5f4100ffff", "7f7f6100ffff",
    // Break occurring on its own outside of an indefinite-length item.
    "ff",
    // Break occurring in a definite-length array or map or a tag.
    "81ff", "8200ff", "a1ff", "a1ff00", "a100ff", "a20000ff", "9f81ff", "9f829f819f9fffffffff",
    // Break in an indefinite-length map that would lead to an odd number of items.
    "bf00ff", "bf000000ff",
    // Major type 0, 1, 6 with additional information 31.
    "1f", "3f", "df",
    // Trailing bytes and empty input.
    "0000", "",
    // Invalid UTF-8.
    "61ff", "62c328",
  ]

  /// Well-formed input beyond Appendix A: non-preferred widths, duplicate
  /// keys, nesting, empty chunks, NaN payloads, and unusual text.
  static let wellFormed = [
    "1800", "1b0000000000000001", "3800", "5800", "7800", "9800", "b800", "d80000",
    "a201020103", "a20102180103", "a2f93c0001fb3ff000000000000002", "a1a20102010300",
    "5fff", "7fff", "5f40ff", "7f60ff", "bfff", "9f9fffff", "bf5fff7fffff",
    "fa7fc00001", "f9fe00", "fb7ff0000000000001", "fa3fc00000", "fb3ff8000000000000",
    "c249010000000000000000", "c24900ffffffffffffffff", "c25f49010000000000000000ff",
    "c2c349010000000000000000", "d9d9f7a0", "c1c2c3c400",
    "6100", "62c280", "63efbbbf", "63efbfbf", "64f48fbfbf", "6a22005c2f080c0a0d097f",
    "e0", "f3", "f820", "f8ff", "8ae0f3f4f5f6f7f820f93e00fa3fc00000fb3ff8000000000000",
    "a56161016162820203616320616418186165a161669f0102ff",
    "bf6161bf6162bf6163bf6164f6ffffffff",
  ]

  private enum Outcome: Equatable {
    case success
    case failure(CBORLDErrorCode?)

    init(_ body: () throws -> Void) {
      do {
        try body()
        self = .success
      } catch {
        self = .failure((error as? CBORLDError)?.code)
      }
    }
  }

  func testMalformedInputIsRejectedLikeTheDecoder() {
    for hexValue in Self.malformed {
      let bytes = hex(hexValue)
      XCTAssertThrowsError(try CBORItem.decode(bytes), hexValue) { error in
        XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR, hexValue)
      }
      XCTAssertThrowsError(try CBORDiagnostic.notation(forEncoded: bytes), hexValue) { error in
        XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR, hexValue)
      }
      XCTAssertThrowsError(try CBORDiagnostic.annotatedHex(bytes), hexValue) { error in
        XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR, hexValue)
      }
    }
  }

  func testErrorsCarryTheSameOffsetsAsTheDecoder() {
    for hexValue in Self.malformed {
      let bytes = hex(hexValue)
      var decoderError: CBORLDError?
      var tokenizerError: CBORLDError?
      XCTAssertThrowsError(try CBORItem.decode(bytes)) { decoderError = $0 as? CBORLDError }
      XCTAssertThrowsError(try CBORDiagnostic.notation(forEncoded: bytes)) {
        tokenizerError = $0 as? CBORLDError
      }
      XCTAssertEqual(tokenizerError, decoderError, hexValue)
    }
  }

  func testWellFormedInputIsAccepted() throws {
    for hexValue in Self.wellFormed + appendixA.map(\.hex) {
      let bytes = hex(hexValue)
      XCTAssertNoThrow(try CBORItem.decode(bytes), hexValue)
      XCTAssertNoThrow(try CBORDiagnostic.notation(forEncoded: bytes), hexValue)
      XCTAssertEqual(
        AnnotatedHexTests.bytes(ofDump: try CBORDiagnostic.annotatedHex(bytes)), hexValue)
    }
  }

  /// Options that change how notation is written.
  private static let styles: [CBORDiagnostic.Options] = [
    .init(),
    .rfc8949,
    .pretty,
    .init(floatWidthIndicators: true),
    .init(encodingIndicators: true),
    .init(layout: .pretty(indent: 4), floatWidthIndicators: true, encodingIndicators: true),
    .init(foldsBignums: false),
  ]

  func testNotationOfPreferredDefiniteInputEqualsNotationOfTheDecodedItem() throws {
    var compared = 0
    for hexValue in appendixA.map(\.hex) + Self.wellFormed {
      let bytes = hex(hexValue)
      let item = try CBORItem.decode(bytes)
      // Re-encoding reproduces exactly the definite-length input with
      // preferred arguments.
      guard try item.encoded() == bytes else { continue }
      compared += 1
      for style in Self.styles {
        XCTAssertEqual(
          try CBORDiagnostic.notation(forEncoded: bytes, options: style),
          CBORDiagnostic.notation(for: item, options: style), hexValue)
      }
    }
    XCTAssertGreaterThanOrEqual(compared, 70)
  }

  // MARK: Limits

  private func assertAgreement(
    _ bytes: Data, _ limits: CBORLDDecodingLimits, expecting expected: Outcome,
    _ label: String, file: StaticString = #filePath, line: UInt = #line
  ) {
    let decoded = Outcome { _ = try CBORItem.decode(bytes, limits: limits) }
    let notation = Outcome { _ = try CBORDiagnostic.notation(forEncoded: bytes, limits: limits) }
    let dump = Outcome { _ = try CBORDiagnostic.annotatedHex(bytes, limits: limits) }
    XCTAssertEqual(decoded, expected, label, file: file, line: line)
    XCTAssertEqual(notation, expected, label, file: file, line: line)
    XCTAssertEqual(dump, expected, label, file: file, line: line)
  }

  func testResourceLimits() {
    let limit = Outcome.failure(.resourceLimit)
    // Nesting.
    let deep = Data(repeating: 0x81, count: 200) + Data([0x00])
    assertAgreement(deep, .init(), expecting: limit, "nesting")
    assertAgreement(deep, .init(maximumNestingDepth: 300), expecting: .success, "nesting")
    assertAgreement(
      Data(repeating: 0xc1, count: 129) + Data([0x00]), .init(), expecting: limit, "tags")
    assertAgreement(
      Data(repeating: 0xc1, count: 128) + Data([0x00]), .init(), expecting: .success, "tags")
    assertAgreement(
      Data(repeating: 0x9f, count: 129) + Data(repeating: 0xff, count: 129), .init(),
      expecting: .success, "indefinite nesting")
    assertAgreement(
      Data(repeating: 0x9f, count: 130) + Data(repeating: 0xff, count: 130), .init(),
      expecting: limit, "indefinite nesting")
    assertAgreement(hex("818100"), .init(maximumNestingDepth: 1), expecting: limit, "depth 1")
    assertAgreement(hex("8100"), .init(maximumNestingDepth: 1), expecting: .success, "depth 1")
    assertAgreement(hex("00"), .init(maximumNestingDepth: 0), expecting: .success, "depth 0")
    assertAgreement(hex("80"), .init(maximumNestingDepth: 0), expecting: .success, "depth 0")
    assertAgreement(hex("8100"), .init(maximumNestingDepth: 0), expecting: limit, "depth 0")
    // A huge declared count fails before anything is read.
    assertAgreement(hex("9b00ffffffffffffff"), .init(), expecting: limit, "count")
    assertAgreement(hex("bb00000000ffffffff"), .init(), expecting: limit, "count")
    assertAgreement(
      hex("9b00ffffffffffffff"), .init(maximumContainerItems: Int.max),
      expecting: .failure(.notCBOR), "count")
    assertAgreement(
      hex("bb7fffffffffffffff"), .init(maximumContainerItems: Int.max),
      expecting: .failure(.notCBOR), "count")
    // Container size.
    let two = CBORLDDecodingLimits(maximumContainerItems: 2)
    assertAgreement(hex("83010203"), two, expecting: limit, "items")
    assertAgreement(hex("820102"), two, expecting: .success, "items")
    assertAgreement(hex("9f010203ff"), two, expecting: limit, "items")
    assertAgreement(hex("9f0102ff"), two, expecting: .success, "items")
    assertAgreement(hex("a3010102020303"), two, expecting: limit, "items")
    assertAgreement(hex("bf010102020303ff"), two, expecting: limit, "items")
    assertAgreement(hex("bf01010202ff"), two, expecting: .success, "items")
    // String chunks are not container items.
    assertAgreement(hex("5f410141024103ff"), two, expecting: .success, "chunks")
    // Input size.
    assertAgreement(hex("4401020304"), .init(maximumInputBytes: 4), expecting: limit, "size")
    assertAgreement(hex("4401020304"), .init(maximumInputBytes: 5), expecting: .success, "size")
    // Negative limits.
    assertAgreement(hex("00"), .init(maximumInputBytes: -1), expecting: limit, "negative")
    assertAgreement(hex("00"), .init(maximumNestingDepth: -1), expecting: limit, "negative")
    assertAgreement(hex("00"), .init(maximumContainerItems: -1), expecting: limit, "negative")
    assertAgreement(hex("00"), .init(cancellationCheckStride: 0), expecting: limit, "stride")
  }

  func testIndefiniteLengthCanBeRejected() {
    let definiteOnly = CBORLDDecodingLimits(allowsIndefiniteLengthItems: false)
    for row in appendixA.suffix(appendixAIndefiniteCount) {
      assertAgreement(hex(row.hex), .init(), expecting: .success, row.hex)
      assertAgreement(hex(row.hex), definiteOnly, expecting: .failure(.notCBOR), row.hex)
    }
    for row in appendixA.dropLast(appendixAIndefiniteCount) {
      assertAgreement(hex(row.hex), .strict, expecting: .success, row.hex)
    }
  }

  func testDuplicateMapKeysCanBeRejected() {
    let unique = CBORLDDecodingLimits(rejectDuplicateMapKeys: true)
    let duplicates = [
      // {1: 2, 1: 3}, the same key in a wider encoding, and in another
      // float width.
      "a201020103", "a20102180103", "a2f93c0001fb3ff000000000000002",
      // Inside a key, inside a value, and in an indefinite-length map.
      "a1a20102010300", "a100a201020103", "bf01020103ff", "bf616100616101ff",
      // Keys that differ only in how they are chunked or ordered.
      "a2420102005f41014102ff00", "a2a20102030400a20304010200",
    ]
    for duplicate in duplicates {
      assertAgreement(hex(duplicate), .init(), expecting: .success, duplicate)
      assertAgreement(hex(duplicate), unique, expecting: .failure(.notCBOR), duplicate)
    }
    let distinctKeys = [
      "a201020304", "a2616100614100", "a201002000", "a2a1010200a1010300", "bf01020304ff",
    ]
    for distinct in distinctKeys {
      assertAgreement(hex(distinct), unique, expecting: .success, distinct)
    }
  }

  func testSequenceLimitsAgree() {
    let two = CBORLDDecodingLimits(maximumContainerItems: 2)
    for (hexValue, limits) in [("010203", two), ("0102", two), ("", two), ("0102ff", .init())] {
      let bytes = hex(hexValue)
      let decoded = Outcome { _ = try CBORItem.decodeSequence(bytes, limits: limits) }
      let notation = Outcome {
        _ = try CBORDiagnostic.notation(
          forEncoded: bytes, limits: limits, options: .init(sequence: true))
      }
      let dump = Outcome {
        _ = try CBORDiagnostic.annotatedHex(bytes, limits: limits, options: .init(sequence: true))
      }
      XCTAssertEqual(notation, decoded, hexValue)
      XCTAssertEqual(dump, decoded, hexValue)
    }
  }

  // MARK: Randomized

  /// Whether every NaN in `item` is the quiet NaN of its width, the only
  /// NaN the notation can express.
  private func hasOnlyCanonicalNaNs(_ item: CBORItem) -> Bool {
    switch item {
    case .float(let float):
      guard float.value.isNaN else { return true }
      switch float.width {
      case .half: return float.bits == 0x7e00
      case .single: return float.bits == 0x7fc0_0000
      case .double: return float.bits == 0x7ff8_0000_0000_0000
      }
    case .array(let items):
      return items.allSatisfy(hasOnlyCanonicalNaNs)
    case .map(let pairs):
      return pairs.allSatisfy { hasOnlyCanonicalNaNs($0.key) && hasOnlyCanonicalNaNs($0.value) }
    case .tagged(_, let content):
      return hasOnlyCanonicalNaNs(content)
    default:
      return true
    }
  }

  private func mutated(_ seed: Data, _ generator: inout SplitMix64, seeds: [Data]) -> Data {
    let interesting: [UInt8] = [
      0xff, 0x5f, 0x7f, 0x9f, 0xbf, 0x1f, 0x18, 0x19, 0x1b, 0x40, 0x60, 0x80, 0xa0, 0xa1, 0x81,
      0xc2, 0xc3, 0xf8, 0xf9, 0xfa, 0xfb, 0x00, 0x01, 0x82, 0xa2, 0x41, 0x61, 0x58, 0x78, 0x98,
    ]
    func randomByte(_ generator: inout SplitMix64) -> UInt8 {
      generator.next(below: 3) == 0
        ? UInt8(truncatingIfNeeded: generator.next())
        : interesting[generator.next(below: interesting.count)]
    }
    var bytes = [UInt8](seed)
    for _ in 0..<generator.next(below: 4) {
      switch generator.next(below: 7) {
      case 0 where !bytes.isEmpty:
        bytes.removeLast(min(bytes.count, generator.next(below: 3) + 1))
      case 1 where !bytes.isEmpty:
        bytes[generator.next(below: bytes.count)] = randomByte(&generator)
      case 2:
        bytes.insert(randomByte(&generator), at: generator.next(below: bytes.count + 1))
      case 3 where !bytes.isEmpty:
        bytes.remove(at: generator.next(below: bytes.count))
      case 4:
        bytes.insert(randomByte(&generator), at: 0)
      case 5:
        bytes += [UInt8](seeds[generator.next(below: seeds.count)])
      default:
        bytes.append(randomByte(&generator))
      }
    }
    return Data(bytes)
  }

  func testRandomInputAgreesWithTheDecoder() throws {
    let seeds = (appendixA.map(\.hex) + Self.wellFormed + Self.malformed).map(hex)
    let limitSets: [CBORLDDecodingLimits] = [
      .init(),
      .strict,
      .init(maximumInputBytes: 24, maximumNestingDepth: 2, maximumContainerItems: 3),
      .init(maximumNestingDepth: 1, rejectDuplicateMapKeys: true),
    ]
    let widths = CBORDiagnostic.Options(floatWidthIndicators: true)
    let marked = CBORDiagnostic.Options(floatWidthIndicators: true, encodingIndicators: true)
    var generator = SplitMix64(seed: 0xc0ffee)
    var accepted = 0
    var rejected = 0
    var sequences = 0
    var preferred = 0

    for round in 0..<40_000 {
      let bytes: Data
      if round % 8 == 0 {
        bytes = Data(
          (0..<generator.next(below: 12)).map { _ in UInt8(truncatingIfNeeded: generator.next()) })
      } else {
        bytes = mutated(seeds[generator.next(below: seeds.count)], &generator, seeds: seeds)
      }
      let label = hexString(bytes)

      for limits in limitSets {
        let decoded = Outcome { _ = try CBORItem.decode(bytes, limits: limits) }
        XCTAssertEqual(
          Outcome { _ = try CBORDiagnostic.notation(forEncoded: bytes, limits: limits) }, decoded,
          label)
        XCTAssertEqual(
          Outcome { _ = try CBORDiagnostic.annotatedHex(bytes, limits: limits) }, decoded, label)

        let sequence = Outcome { _ = try CBORItem.decodeSequence(bytes, limits: limits) }
        XCTAssertEqual(
          Outcome {
            _ = try CBORDiagnostic.notation(
              forEncoded: bytes, limits: limits, options: .init(sequence: true))
          }, sequence, label)
        XCTAssertEqual(
          Outcome {
            _ = try CBORDiagnostic.annotatedHex(
              bytes, limits: limits, options: .init(sequence: true))
          }, sequence, label)
      }

      if let items = try? CBORItem.decodeSequence(bytes), items.count != 1 {
        sequences += 1
        XCTAssertEqual(
          AnnotatedHexTests.bytes(
            ofDump: try CBORDiagnostic.annotatedHex(bytes, options: .init(sequence: true))),
          label)
        if items.allSatisfy(hasOnlyCanonicalNaNs) {
          let text = try CBORDiagnostic.notation(
            forEncoded: bytes, options: .init(floatWidthIndicators: true, sequence: true))
          XCTAssertEqual(try CBORDiagnostic.parseSequence(text), items, label)
          XCTAssertEqual(CBORDiagnostic.notation(forSequence: items).isEmpty, items.isEmpty)
        }
      }

      guard let item = try? CBORItem.decode(bytes) else {
        rejected += 1
        continue
      }
      accepted += 1
      // The dump keeps every byte.
      XCTAssertEqual(
        AnnotatedHexTests.bytes(ofDump: try CBORDiagnostic.annotatedHex(bytes)), label)
      XCTAssertEqual(
        AnnotatedHexTests.bytes(
          ofDump: try CBORDiagnostic.annotatedHex(bytes, options: .init(indent: 0))), label)

      // Notation parses back to the decoded item.
      if hasOnlyCanonicalNaNs(item) {
        for style in [
          widths, marked, .init(layout: .pretty(indent: 1), floatWidthIndicators: true),
        ] {
          let fromBytes = try CBORDiagnostic.notation(forEncoded: bytes, options: style)
          XCTAssertEqual(try CBORDiagnostic.parse(fromBytes), item, "\(label): \(fromBytes)")
          let fromItem = CBORDiagnostic.notation(for: item, options: style)
          XCTAssertEqual(try CBORDiagnostic.parse(fromItem), item, "\(label): \(fromItem)")
        }
        let plain = try CBORDiagnostic.parse(try CBORDiagnostic.notation(forEncoded: bytes))
        XCTAssertTrue(plain.hasSameEncoding(as: item), label)
      }

      // For preferred definite-length input both views are the same text.
      if try item.encoded() == bytes {
        preferred += 1
        for style in Self.styles {
          XCTAssertEqual(
            try CBORDiagnostic.notation(forEncoded: bytes, options: style),
            CBORDiagnostic.notation(for: item, options: style), label)
        }
      }
    }
    // The corpus must exercise both sides, or the test proves nothing.
    XCTAssertGreaterThan(accepted, 4_000)
    XCTAssertGreaterThan(rejected, 4_000)
    XCTAssertGreaterThan(sequences, 1_000)
    XCTAssertGreaterThan(preferred, 1_000)
  }
}
