import Foundation
import XCTest

@testable import CBORLD

final class CBORItemTests: XCTestCase {
  private func hex(_ string: String) -> Data {
    var data = Data()
    var index = string.startIndex
    while index < string.endIndex {
      let next = string.index(index, offsetBy: 2)
      data.append(UInt8(string[index..<next], radix: 16)!)
      index = next
    }
    return data
  }

  private func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
  }

  /// RFC 8949 Appendix A examples whose encoding is already preferred and
  /// definite length, so decode then encode must reproduce the bytes.
  private let roundTrips: [(hex: String, item: CBORItem)] = [
    ("00", 0),
    ("01", 1),
    ("0a", 10),
    ("17", 23),
    ("1818", 24),
    ("1819", 25),
    ("1864", 100),
    ("1903e8", 1000),
    ("1a000f4240", 1_000_000),
    ("1b000000e8d4a51000", 1_000_000_000_000),
    ("1bffffffffffffffff", .unsigned(UInt64.max)),
    ("c249010000000000000000", .tagged(2, .bytes(Data([1, 0, 0, 0, 0, 0, 0, 0, 0])))),
    ("3bffffffffffffffff", .negative(UInt64.max)),
    ("c349010000000000000000", .tagged(3, .bytes(Data([1, 0, 0, 0, 0, 0, 0, 0, 0])))),
    ("20", -1),
    ("29", -10),
    ("3863", -100),
    ("3903e7", -1000),
    ("f90000", .float(CBORFloat(bits: 0x0000, width: .half)!)),
    ("f98000", .float(CBORFloat(bits: 0x8000, width: .half)!)),
    ("f93c00", 1.0),
    ("fb3ff199999999999a", 1.1),
    ("f93e00", 1.5),
    ("f97bff", 65504.0),
    ("fa47c35000", 100000.0),
    ("fa7f7fffff", 3.4028234663852886e+38),
    ("fb7e37e43c8800759c", 1.0e+300),
    ("f90001", 5.960464477539063e-8),
    ("f90400", 0.00006103515625),
    ("f9c400", -4.0),
    ("fbc010666666666666", -4.1),
    ("f97c00", .float(CBORFloat(Double.infinity))),
    ("f97e00", .float(CBORFloat(Double.nan))),
    ("f9fc00", .float(CBORFloat(-Double.infinity))),
    ("f4", false),
    ("f5", true),
    ("f6", nil),
    ("f7", .undefined),
    ("f0", .simple(16)),
    ("f8ff", .simple(255)),
    ("c074323031332d30332d32315432303a30343a30305a", .tagged(0, "2013-03-21T20:04:00Z")),
    ("c11a514b67b0", .tagged(1, 1_363_896_240)),
    ("c1fb41d452d9ec200000", .tagged(1, 1363896240.5)),
    ("d74401020304", .tagged(23, .bytes(Data([1, 2, 3, 4])))),
    ("d818456449455446", .tagged(24, .bytes(Data("dIETF".utf8)))),
    (
      "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
      .tagged(32, "http://www.example.com")
    ),
    ("40", .bytes(Data())),
    ("4401020304", .bytes(Data([1, 2, 3, 4]))),
    ("60", ""),
    ("6161", "a"),
    ("6449455446", "IETF"),
    ("62225c", "\"\\"),
    ("62c3bc", "\u{00fc}"),
    ("63e6b0b4", "\u{6c34}"),
    ("64f0908591", "\u{10151}"),
    ("80", []),
    ("83010203", [1, 2, 3]),
    ("8301820203820405", [1, [2, 3], [4, 5]]),
    (
      "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
      .array((1...25).map { CBORItem(Int64($0)) })
    ),
    ("a0", [:]),
    ("a201020304", [1: 2, 3: 4]),
    ("a26161016162820203", ["a": 1, "b": [2, 3]]),
    ("826161a161626163", ["a", ["b": "c"]]),
    (
      "a56161614161626142616361436164614461656145",
      ["a": "A", "b": "B", "c": "C", "d": "D", "e": "E"]
    ),
  ]

  func testAppendixAExamplesRoundTrip() throws {
    for (hexValue, expected) in roundTrips {
      let bytes = hex(hexValue)
      let decoded = try CBORItem.decode(bytes)
      XCTAssertEqual(decoded, expected, hexValue)
      XCTAssertEqual(hexString(try decoded.encoded()), hexValue, hexValue)
      XCTAssertEqual(hexString(try expected.encoded()), hexValue, hexValue)
    }
  }

  func testFloatValuesAndWidths() throws {
    XCTAssertEqual(try CBORItem.decode(hex("f93c00")).floatValue, 1.0)
    XCTAssertEqual(try CBORItem.decode(hex("fa47c35000")).floatValue, 100000.0)
    XCTAssertEqual(try CBORItem.decode(hex("fb3ff199999999999a")).floatValue, 1.1)
    // Non-preferred widths survive a preserving round trip and shorten under
    // deterministic encoding.
    for wide in ["fa3fc00000", "fb3ff8000000000000"] {
      let item = try CBORItem.decode(hex(wide))
      XCTAssertEqual(item.floatValue, 1.5)
      XCTAssertEqual(hexString(try item.encoded()), wide)
      XCTAssertEqual(hexString(try item.encoded(.deterministic)), "f93e00")
    }
    // A NaN payload is kept exactly.
    let payload = try CBORItem.decode(hex("fa7fc00001"))
    XCTAssertEqual(hexString(try payload.encoded()), "fa7fc00001")
    XCTAssertEqual(payload, payload)
    XCTAssertNil(CBORFloat(bits: 0x1_0000, width: .half))
  }

  func testIndefiniteLengthItemsDecodeToTheDefiniteModel() throws {
    let cases: [(String, CBORItem)] = [
      ("5f42010243030405ff", .bytes(Data([1, 2, 3, 4, 5]))),
      ("7f657374726561646d696e67ff", "streaming"),
      ("9fff", []),
      ("9f018202039f0405ffff", [1, [2, 3], [4, 5]]),
      ("9f01820203820405ff", [1, [2, 3], [4, 5]]),
      ("83018202039f0405ff", [1, [2, 3], [4, 5]]),
      ("83019f0203ff820405", [1, [2, 3], [4, 5]]),
      ("bf61610161629f0203ffff", ["a": 1, "b": [2, 3]]),
      ("826161bf61626163ff", ["a", ["b": "c"]]),
      ("bf6346756ef563416d7421ff", ["Fun": true, "Amt": -2]),
    ]
    for (hexValue, expected) in cases {
      XCTAssertEqual(try CBORItem.decode(hex(hexValue)), expected, hexValue)
      XCTAssertThrowsError(
        try CBORItem.decode(hex(hexValue), limits: .init(allowsIndefiniteLengthItems: false)),
        hexValue)
    }
  }

  /// RFC 8949 Appendix F: examples of input that is not well-formed.
  func testMalformedInputIsRejected() {
    let malformed = [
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
    for hexValue in malformed {
      XCTAssertThrowsError(try CBORItem.decode(hex(hexValue)), hexValue) { error in
        XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR, hexValue)
      }
    }
  }

  func testLimits() {
    // Nesting.
    let deep = Data(repeating: 0x81, count: 200) + Data([0x00])
    XCTAssertThrowsError(try CBORItem.decode(deep)) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .resourceLimit)
    }
    XCTAssertNoThrow(try CBORItem.decode(deep, limits: .init(maximumNestingDepth: 300)))
    // A huge declared count fails before any allocation.
    XCTAssertThrowsError(try CBORItem.decode(hex("9b00ffffffffffffff")))
    XCTAssertThrowsError(try CBORItem.decode(hex("bb00000000ffffffff")))
    // Container size.
    XCTAssertThrowsError(
      try CBORItem.decode(hex("83010203"), limits: .init(maximumContainerItems: 2))
    ) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .resourceLimit)
    }
    XCTAssertThrowsError(
      try CBORItem.decode(hex("9f010203ff"), limits: .init(maximumContainerItems: 2)))
    // Input size.
    XCTAssertThrowsError(
      try CBORItem.decode(hex("4401020304"), limits: .init(maximumInputBytes: 4)))
  }

  func testDuplicateMapKeys() throws {
    // {1: 2, 1: 3}, and the same key in a wider encoding.
    for duplicate in ["a201020103", "a20102180103", "a2f93c0001fb3ff000000000000002"] {
      let item = try CBORItem.decode(hex(duplicate))
      XCTAssertEqual(item.mapValue?.count, 2, duplicate)
      XCTAssertThrowsError(
        try CBORItem.decode(hex(duplicate), limits: .init(rejectDuplicateMapKeys: true)),
        duplicate)
    }
    XCTAssertNoThrow(
      try CBORItem.decode(hex("a201020304"), limits: .init(rejectDuplicateMapKeys: true)))
  }

  func testNonPreferredArgumentsDecodeAndReencodeShortest() throws {
    XCTAssertEqual(try CBORItem.decode(hex("1800")), 0)
    XCTAssertEqual(try CBORItem.decode(hex("1b0000000000000001")), 1)
    XCTAssertEqual(hexString(try CBORItem.decode(hex("1b0000000000000001")).encoded()), "01")
    XCTAssertEqual(hexString(try CBORItem.decode(hex("5800")).encoded()), "40")
  }

  func testDeterministicEncodingSortsKeysBytewise() throws {
    // RFC 8949 section 4.2.1 example order: 10, 100, -1, "z", "aa", [100], [-1], false.
    let item: CBORItem = [
      false: 8, [-1]: 7, "aa": 5, "z": 4, [100]: 6, -1: 3, 100: 2, 10: 1,
    ]
    let sorted = try CBORItem.decode(try item.encoded(.deterministic))
    XCTAssertEqual(sorted.mapValue?.map(\.value), [1, 2, 3, 4, 5, 6, 7, 8])
    XCTAssertEqual(sorted.mapValue?.map(\.key), [10, 100, -1, "z", "aa", [100], [-1], false])
    // Preserving keeps the given order.
    XCTAssertEqual(try CBORItem.decode(try item.encoded()), item)
    XCTAssertTrue(item.hasSameEncoding(as: sorted))
    XCTAssertNotEqual(item, sorted)
  }

  func testSequencesAndPrefixes() throws {
    XCTAssertEqual(try CBORItem.decodeSequence(Data()), [])
    XCTAssertEqual(try CBORItem.decodeSequence(hex("0102836161f5f6")), [1, 2, ["a", true, nil]])
    XCTAssertThrowsError(try CBORItem.decodeSequence(hex("010283")))
    XCTAssertThrowsError(
      try CBORItem.decodeSequence(hex("010203"), limits: .init(maximumContainerItems: 2)))
    let prefix = try CBORItem.decodePrefix(hex("8201020304"))
    XCTAssertEqual(prefix.item, [1, 2])
    XCTAssertEqual(prefix.byteCount, 3)
    // A slice with a non-zero start index decodes like fresh data.
    let slice = hex("ffff8201020304")[2..<5]
    XCTAssertEqual(try CBORItem.decode(slice), [1, 2])
  }

  func testAccessors() throws {
    let item: CBORItem = ["n": -5, "list": [1, "two"], 7: .bytes(Data([9]))]
    XCTAssertEqual(item["n"]?.integerValue, -5)
    XCTAssertEqual(item["list"]?[at: 1]?.textValue, "two")
    XCTAssertNil(item["list"]?[at: 2])
    XCTAssertNil(item["list"]?[1])
    XCTAssertEqual(item[7]?.bytesValue, Data([9]))
    XCTAssertNil(item["missing"])
    XCTAssertEqual(CBORItem.negative(UInt64.max).integerValue, nil)
    XCTAssertEqual(CBORItem(Int64.min).integerValue, Int64.min)
    XCTAssertEqual(CBORItem.tagged(1, .tagged(2, 3)).untagged, 3)
    XCTAssertEqual(CBORItem.tagged(1, 3).tag, 1)
    XCTAssertEqual(CBORItem.unsigned(1).majorType, 0)
    XCTAssertEqual(CBORItem.null.majorType, 7)
  }

  func testReservedSimpleValuesDoNotEncode() {
    // 20...23 are bool, null, and undefined; 24...31 are reserved.
    for value: UInt8 in 20...31 {
      XCTAssertThrowsError(try CBORItem.simple(value).encoded())
    }
    XCTAssertEqual(try CBORItem.simple(19).encoded(), Data([0xf3]))
    XCTAssertEqual(try CBORItem.simple(32).encoded(), Data([0xf8, 0x20]))
  }
}
