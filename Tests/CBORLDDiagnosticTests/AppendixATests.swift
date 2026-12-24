import CBORLD
import Foundation
import XCTest

@testable import CBORLDDiagnostic

func hex(_ string: String) -> Data {
  var data = Data()
  var index = string.startIndex
  while index < string.endIndex {
    let next = string.index(index, offsetBy: 2)
    data.append(UInt8(string[index..<next], radix: 16)!)
    index = next
  }
  return data
}

func hexString(_ data: Data) -> String {
  data.map { String(format: "%02x", $0) }.joined()
}

/// RFC 8949 Appendix A, "Examples of Encoded CBOR Data Items" (Table 6),
/// complete and in order: the "Diagnostic" column and the "Encoded" column
/// without its `0x`. Transcribed mechanically from
/// https://www.rfc-editor.org/rfc/rfc8949.txt; cells the RFC wraps over
/// several lines are joined, the diagnostic ones with a space.
let appendixA: [(diagnostic: String, hex: String)] = [
  (#"0"#, "00"),
  (#"1"#, "01"),
  (#"10"#, "0a"),
  (#"23"#, "17"),
  (#"24"#, "1818"),
  (#"25"#, "1819"),
  (#"100"#, "1864"),
  (#"1000"#, "1903e8"),
  (#"1000000"#, "1a000f4240"),
  (#"1000000000000"#, "1b000000e8d4a51000"),
  (#"18446744073709551615"#, "1bffffffffffffffff"),
  (#"18446744073709551616"#, "c249010000000000000000"),
  (#"-18446744073709551616"#, "3bffffffffffffffff"),
  (#"-18446744073709551617"#, "c349010000000000000000"),
  (#"-1"#, "20"),
  (#"-10"#, "29"),
  (#"-100"#, "3863"),
  (#"-1000"#, "3903e7"),
  (#"0.0"#, "f90000"),
  (#"-0.0"#, "f98000"),
  (#"1.0"#, "f93c00"),
  (#"1.1"#, "fb3ff199999999999a"),
  (#"1.5"#, "f93e00"),
  (#"65504.0"#, "f97bff"),
  (#"100000.0"#, "fa47c35000"),
  (#"3.4028234663852886e+38"#, "fa7f7fffff"),
  (#"1.0e+300"#, "fb7e37e43c8800759c"),
  (#"5.960464477539063e-8"#, "f90001"),
  (#"0.00006103515625"#, "f90400"),
  (#"-4.0"#, "f9c400"),
  (#"-4.1"#, "fbc010666666666666"),
  (#"Infinity"#, "f97c00"),
  (#"NaN"#, "f97e00"),
  (#"-Infinity"#, "f9fc00"),
  (#"Infinity"#, "fa7f800000"),
  (#"NaN"#, "fa7fc00000"),
  (#"-Infinity"#, "faff800000"),
  (#"Infinity"#, "fb7ff0000000000000"),
  (#"NaN"#, "fb7ff8000000000000"),
  (#"-Infinity"#, "fbfff0000000000000"),
  (#"false"#, "f4"),
  (#"true"#, "f5"),
  (#"null"#, "f6"),
  (#"undefined"#, "f7"),
  (#"simple(16)"#, "f0"),
  (#"simple(255)"#, "f8ff"),
  (#"0("2013-03-21T20:04:00Z")"#, "c074323031332d30332d32315432303a30343a30305a"),
  (#"1(1363896240)"#, "c11a514b67b0"),
  (#"1(1363896240.5)"#, "c1fb41d452d9ec200000"),
  (#"23(h'01020304')"#, "d74401020304"),
  (#"24(h'6449455446')"#, "d818456449455446"),
  (#"32("http://www.example.com")"#, "d82076687474703a2f2f7777772e6578616d706c652e636f6d"),
  (#"h''"#, "40"),
  (#"h'01020304'"#, "4401020304"),
  (#""""#, "60"),
  (#""a""#, "6161"),
  (#""IETF""#, "6449455446"),
  (#""\"\\""#, "62225c"),
  (#""\u00fc""#, "62c3bc"),
  (#""\u6c34""#, "63e6b0b4"),
  (#""\ud800\udd51""#, "64f0908591"),
  (#"[]"#, "80"),
  (#"[1, 2, 3]"#, "83010203"),
  (#"[1, [2, 3], [4, 5]]"#, "8301820203820405"),
  (
    #"[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]"#,
    "98190102030405060708090a0b0c0d0e0f101112131415161718181819"
  ),
  (#"{}"#, "a0"),
  (#"{1: 2, 3: 4}"#, "a201020304"),
  (#"{"a": 1, "b": [2, 3]}"#, "a26161016162820203"),
  (#"["a", {"b": "c"}]"#, "826161a161626163"),
  (
    #"{"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}"#,
    "a56161614161626142616361436164614461656145"
  ),
  (#"(_ h'0102', h'030405')"#, "5f42010243030405ff"),
  (#"(_ "strea", "ming")"#, "7f657374726561646d696e67ff"),
  (#"[_ ]"#, "9fff"),
  (#"[_ 1, [2, 3], [_ 4, 5]]"#, "9f018202039f0405ffff"),
  (#"[_ 1, [2, 3], [4, 5]]"#, "9f01820203820405ff"),
  (#"[1, [2, 3], [_ 4, 5]]"#, "83018202039f0405ff"),
  (#"[1, [_ 2, 3], [4, 5]]"#, "83019f0203ff820405"),
  (
    #"[_ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]"#,
    "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff"
  ),
  (#"{_ "a": 1, "b": [_ 2, 3]}"#, "bf61610161629f0203ffff"),
  (#"["a", {_ "b": "c"}]"#, "826161bf61626163ff"),
  (#"{_ "Fun": true, "Amt": -2}"#, "bf6346756ef563416d7421ff"),
]

/// The rows of Appendix A that use an indefinite-length encoding.
let appendixAIndefiniteCount = 11

final class AppendixATests: XCTestCase {
  private var definiteRows: ArraySlice<(diagnostic: String, hex: String)> {
    appendixA.dropLast(appendixAIndefiniteCount)
  }

  func testTableIsComplete() {
    XCTAssertEqual(appendixA.count, 81)
    XCTAssertEqual(definiteRows.count, 70)
    for row in appendixA.suffix(appendixAIndefiniteCount) {
      XCTAssertTrue(row.diagnostic.contains("_ "), row.diagnostic)
    }
    for row in definiteRows {
      XCTAssertFalse(row.diagnostic.contains("_"), row.diagnostic)
    }
  }

  func testNotationOfItemsMatchesEveryDefiniteRow() throws {
    for row in definiteRows {
      let item = try CBORItem.decode(hex(row.hex))
      XCTAssertEqual(CBORDiagnostic.notation(for: item, options: .rfc8949), row.diagnostic, row.hex)
    }
  }

  func testNotationOfEncodedBytesMatchesEveryRow() throws {
    for row in appendixA {
      XCTAssertEqual(
        try CBORDiagnostic.notation(forEncoded: hex(row.hex), options: .rfc8949),
        row.diagnostic, row.hex)
    }
  }

  /// An item is definite length, so its notation is the row's without the
  /// indefinite-length markers and chunk boundaries.
  func testNotationOfItemsDecodedFromIndefiniteRows() throws {
    let expected = [
      "h'0102030405'",
      #""streaming""#,
      "[]",
      "[1, [2, 3], [4, 5]]",
      "[1, [2, 3], [4, 5]]",
      "[1, [2, 3], [4, 5]]",
      "[1, [2, 3], [4, 5]]",
      "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]",
      #"{"a": 1, "b": [2, 3]}"#,
      #"["a", {"b": "c"}]"#,
      #"{"Fun": true, "Amt": -2}"#,
    ]
    for (row, expected) in zip(appendixA.suffix(appendixAIndefiniteCount), expected) {
      let item = try CBORItem.decode(hex(row.hex))
      XCTAssertEqual(CBORDiagnostic.notation(for: item), expected, row.hex)
    }
  }

  func testDefaultOptionsWriteNonASCIITextAsItIs() throws {
    var escaped = 0
    for row in definiteRows {
      let item = try CBORItem.decode(hex(row.hex))
      let notation = CBORDiagnostic.notation(for: item)
      if row.diagnostic.contains("\\u") {
        escaped += 1
        XCTAssertEqual(notation, "\"\(item.textValue ?? "")\"", row.hex)
      } else {
        XCTAssertEqual(notation, row.diagnostic, row.hex)
      }
    }
    XCTAssertEqual(escaped, 3)
    XCTAssertEqual(
      CBORDiagnostic.notation(for: "\u{fc}\u{6c34}\u{10151}"), "\"\u{fc}\u{6c34}\u{10151}\"")
  }

  func testParsingEveryDiagnosticCellGivesTheEncodedItem() throws {
    for row in appendixA {
      let decoded = try CBORItem.decode(hex(row.hex))
      let parsed = try CBORDiagnostic.parse(row.diagnostic)
      // The notation says nothing of float widths, so a float parses to its
      // preferred width; six rows encode Infinity and NaN wider than that.
      XCTAssertTrue(parsed.hasSameEncoding(as: decoded), row.diagnostic)
      let wide = [
        "fa7f800000", "fa7fc00000", "faff800000",
        "fb7ff0000000000000", "fb7ff8000000000000", "fbfff0000000000000",
      ]
      if !wide.contains(row.hex) { XCTAssertEqual(parsed, decoded, row.diagnostic) }
    }
  }

  func testNotationRoundTripsThroughTheParserForEveryRow() throws {
    let widths = CBORDiagnostic.Options(floatWidthIndicators: true)
    let styles: [CBORDiagnostic.Options] = [
      widths,
      .init(floatWidthIndicators: true, escapesNonASCII: true),
      .init(layout: .pretty(indent: 2), floatWidthIndicators: true),
      .init(floatWidthIndicators: true, foldsBignums: false),
    ]
    for row in appendixA {
      let bytes = hex(row.hex)
      let item = try CBORItem.decode(bytes)
      for style in styles {
        XCTAssertEqual(
          try CBORDiagnostic.parse(CBORDiagnostic.notation(for: item, options: style)), item,
          row.hex)
        XCTAssertEqual(
          try CBORDiagnostic.parse(
            try CBORDiagnostic.notation(forEncoded: bytes, options: style)), item, row.hex)
      }
      // Without width indicators the value survives, in its preferred width.
      let plain = try CBORDiagnostic.parse(CBORDiagnostic.notation(for: item))
      XCTAssertTrue(plain.hasSameEncoding(as: item), row.hex)
    }
  }
}
