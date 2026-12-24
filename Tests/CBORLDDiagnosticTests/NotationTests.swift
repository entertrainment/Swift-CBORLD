import CBORLD
import Foundation
import XCTest

@testable import CBORLDDiagnostic

final class NotationTests: XCTestCase {
  private func notation(
    _ hexValue: String, _ options: CBORDiagnostic.Options = .init()
  ) throws -> String {
    try CBORDiagnostic.notation(forEncoded: hex(hexValue), options: options)
  }

  // MARK: Floats

  func testFloatLayout() {
    let cases: [(Double, String)] = [
      (0.1, "0.1"),
      (123.456, "123.456"),
      (-2.5e-10, "-2.5e-10"),
      (0.000001, "0.000001"),
      (0.0000001, "1.0e-7"),
      (1.5e-7, "1.5e-7"),
      (1e20, "100000000000000000000.0"),
      (1e21, "1.0e+21"),
      (1.25e21, "1.25e+21"),
      (123456789012345680000.0, "123456789012345680000.0"),
      (9007199254740993.0, "9007199254740992.0"),
      (5e-324, "5.0e-324"),
      (1.7976931348623157e308, "1.7976931348623157e+308"),
      (2.2250738585072014e-308, "2.2250738585072014e-308"),
      (0.3, "0.3"),
      (0.1 + 0.2, "0.30000000000000004"),
      (-1.0, "-1.0"),
      (10.0, "10.0"),
    ]
    for (value, expected) in cases {
      XCTAssertEqual(Scalars.floatText(value), expected)
      XCTAssertEqual(Double(expected), value, expected)
    }
  }

  func testFloatTextReadsBackExactly() throws {
    var generator = SplitMix64(seed: 0x5eed)
    for _ in 0..<20_000 {
      let value = Double(bitPattern: generator.next())
      guard value.isFinite else { continue }
      let text = Scalars.floatText(value)
      XCTAssertEqual(Double(text)?.bitPattern, value.bitPattern, text)
      XCTAssertTrue(text.contains("."), text)
      XCTAssertEqual(try CBORDiagnostic.parse(text), CBORItem(value), text)
    }
  }

  func testFloatWidthIndicators() throws {
    let widths = CBORDiagnostic.Options(floatWidthIndicators: true)
    XCTAssertEqual(try notation("f93e00", widths), "1.5_1")
    XCTAssertEqual(try notation("fa3fc00000", widths), "1.5_2")
    XCTAssertEqual(try notation("fb3ff8000000000000", widths), "1.5_3")
    XCTAssertEqual(try notation("f97e00", widths), "NaN_1")
    XCTAssertEqual(try notation("faff800000", widths), "-Infinity_2")
    XCTAssertEqual(try notation("fb3ff199999999999a", widths), "1.1_3")
    // Without the option a float shows no width at all.
    XCTAssertEqual(try notation("fb3ff8000000000000"), "1.5")
    // Items keep float widths, so the item form marks them too.
    let wide = try CBORItem.decode(hex("fb3ff8000000000000"))
    XCTAssertEqual(CBORDiagnostic.notation(for: wide, options: widths), "1.5_3")
    XCTAssertEqual(CBORDiagnostic.notation(for: [1.5, wide], options: widths), "[1.5_1, 1.5_3]")
  }

  func testNaNPayloadsAreWrittenAsNaN() throws {
    XCTAssertEqual(try notation("fa7fc00001"), "NaN")
    XCTAssertEqual(try notation("f9fe00"), "NaN")
  }

  // MARK: Scalars

  func testIntegersAndSimpleValues() throws {
    XCTAssertEqual(CBORDiagnostic.notation(for: .negative(0)), "-1")
    XCTAssertEqual(CBORDiagnostic.notation(for: .negative(UInt64.max - 1)), "-18446744073709551615")
    XCTAssertEqual(CBORDiagnostic.notation(for: CBORItem(Int64.min)), "-9223372036854775808")
    XCTAssertEqual(CBORDiagnostic.notation(for: .simple(0)), "simple(0)")
    XCTAssertEqual(CBORDiagnostic.notation(for: .simple(32)), "simple(32)")
    // These encode as false, true, null, and undefined.
    XCTAssertEqual(
      CBORDiagnostic.notation(for: [.simple(20), .simple(21), .simple(22), .simple(23)]),
      "[false, true, null, undefined]")
    // Reserved, so it has no encoding, but it still prints.
    XCTAssertEqual(CBORDiagnostic.notation(for: .simple(24)), "simple(24)")
  }

  func testTextEscapes() {
    let text = "a\"b\\c\u{08}\u{0c}\n\r\t\u{00}\u{1f}\u{7f}/\u{e9}\u{1f600}"
    XCTAssertEqual(
      CBORDiagnostic.notation(for: .text(text)),
      #""a\"b\\c\b\f\n\r\t\u0000\u001f\u007f/"# + "\u{e9}\u{1f600}\"")
    XCTAssertEqual(
      CBORDiagnostic.notation(for: .text(text), options: .rfc8949),
      #""a\"b\\c\b\f\n\r\t\u0000\u001f\u007f/\u00e9\ud83d\ude00""#)
    // Characters that would act on a terminal or reorder the line are
    // escaped even when other non-ASCII text is not.
    let unsafe = "\u{85}\u{9b}[2J\u{2028}\u{2029}\u{202e}\u{2066}\u{feff}\u{e9}"
    XCTAssertEqual(
      CBORDiagnostic.notation(for: .text(unsafe)),
      #""\u0085\u009b[2J\u2028\u2029\u202e\u2066\ufeff"# + "\u{e9}\"")
    for options in [CBORDiagnostic.Options(), .rfc8949] {
      for string in [text, unsafe] {
        XCTAssertEqual(
          try CBORDiagnostic.parse(CBORDiagnostic.notation(for: .text(string), options: options)),
          .text(string))
      }
    }
  }

  // MARK: Bignums

  func testBignumFolding() throws {
    let twoTo128 = "c25101" + String(repeating: "00", count: 16)
    XCTAssertEqual(try notation(twoTo128), "340282366920938463463374607431768211456")
    XCTAssertEqual(
      try notation("c35101" + String(repeating: "00", count: 16)),
      "-340282366920938463463374607431768211457")
    XCTAssertEqual(
      try notation("c349ffffffffffffffffff"), "-4722366482869645213696")
    XCTAssertEqual(
      try notation("c2581d" + String(repeating: "ff", count: 29)),
      "6901746346790563787434755862277025452451108972170386555162524223799295")
    // Exactly 10^27, to exercise zero padding between digit groups.
    XCTAssertEqual(
      try notation("c24c033b2e3c9fd0803ce8000000"), "1000000000000000000000000000")

    // Only a bignum that the decimal would parse back to is folded.
    XCTAssertEqual(try notation("c24101"), "2(h'01')")
    XCTAssertEqual(try notation("c248ffffffffffffffff"), "2(h'ffffffffffffffff')")
    XCTAssertEqual(try notation("c24900ffffffffffffffff"), "2(h'00ffffffffffffffff')")
    XCTAssertEqual(try notation("c240"), "2(h'')")
    XCTAssertEqual(try notation("c201"), "2(1)")
    XCTAssertEqual(try notation("c449010000000000000000"), "4(h'010000000000000000')")
    XCTAssertEqual(
      try notation("c25f49010000000000000000ff"), "2((_ h'010000000000000000'))")
    let large = "c2590101" + "01" + String(repeating: "00", count: 256)
    XCTAssertTrue(try notation(large).hasPrefix("2(h'0100"))
    XCTAssertFalse(
      try notation("c2590100" + "01" + String(repeating: "00", count: 255)).contains("h"))

    let unfolded = CBORDiagnostic.Options(foldsBignums: false)
    XCTAssertEqual(try notation("c249010000000000000000", unfolded), "2(h'010000000000000000')")
    XCTAssertEqual(
      CBORDiagnostic.notation(
        for: .tagged(3, .bytes(hex("010000000000000000"))), options: unfolded),
      "3(h'010000000000000000')")
    XCTAssertEqual(
      CBORDiagnostic.notation(for: [.tagged(2, .bytes(hex("010000000000000000"))), 1]),
      "[18446744073709551616, 1]")
  }

  func testBignumsParseBack() throws {
    var generator = SplitMix64(seed: 7)
    for length in 9...40 {
      for tag: UInt64 in [2, 3] {
        var bytes = Data((0..<length).map { _ in UInt8(truncatingIfNeeded: generator.next()) })
        bytes[0] |= 1
        let item = CBORItem.tagged(tag, .bytes(bytes))
        let text = CBORDiagnostic.notation(for: item)
        XCTAssertFalse(text.contains("("), text)
        XCTAssertEqual(try CBORDiagnostic.parse(text), item, text)
      }
    }
  }

  // MARK: The encoded view

  func testIndefiniteLengthForms() throws {
    XCTAssertEqual(try notation("5fff"), "''_")
    XCTAssertEqual(try notation("7fff"), "\"\"_")
    XCTAssertEqual(try notation("5f40ff"), "(_ h'')")
    XCTAssertEqual(try notation("7f60ff"), "(_ \"\")")
    XCTAssertEqual(try notation("7f6161ff"), "(_ \"a\")")
    XCTAssertEqual(try notation("bfff"), "{_ }")
    XCTAssertEqual(try notation("9f9fffff"), "[_ [_ ]]")
    XCTAssertEqual(try notation("c19f01ff"), "1([_ 1])")
    XCTAssertEqual(try notation("bf5fff7fffff"), "{_ ''_: \"\"_}")
    XCTAssertEqual(try notation("825f4101ff7f6161ff"), "[(_ h'01'), (_ \"a\")]")
    XCTAssertEqual(try notation("a15f4101ff9f5fffff"), "{(_ h'01'): [_ ''_]}")
    for text in ["''_", "\"\"_", "(_ h'')", "{_ }", "[_ [_ ]]", "{_ ''_: \"\"_}"] {
      XCTAssertNoThrow(try CBORDiagnostic.parse(text), text)
    }
    XCTAssertEqual(try CBORDiagnostic.parse("''_"), .bytes(Data()))
    XCTAssertEqual(try CBORDiagnostic.parse("\"\"_"), "")
  }

  func testEncodingIndicatorsMarkNonPreferredWidths() throws {
    let marked = CBORDiagnostic.Options(encodingIndicators: true)
    let cases: [(String, String, String)] = [
      ("1800", "0_0", "0"),
      ("1817", "23_0", "23"),
      ("190001", "1_1", "1"),
      ("1a00000001", "1_2", "1"),
      ("1b0000000000000001", "1_3", "1"),
      ("3800", "-1_0", "-1"),
      ("3b0000000000000063", "-100_3", "-100"),
      ("5800", "h''_0", "h''"),
      ("59000101", "h'01'_1", "h'01'"),
      ("780161", "\"a\"_0", "\"a\""),
      ("980101", "[_0 1]", "[1]"),
      ("9900020102", "[_1 1, 2]", "[1, 2]"),
      ("9800", "[_0 ]", "[]"),
      ("b8010102", "{_0 1: 2}", "{1: 2}"),
      ("ba00000000", "{_2 }", "{}"),
      ("d80101", "1_0(1)", "1(1)"),
      ("db000000000000000100", "1_3(0)", "1(0)"),
      ("fa3fc00000", "1.5_2", "1.5"),
      ("fb3ff8000000000000", "1.5_3", "1.5"),
      ("fb7ff0000000000000", "Infinity_3", "Infinity"),
      ("fa7fc00000", "NaN_2", "NaN"),
      ("5f58020102ff", "(_ h'0102'_0)", "(_ h'0102')"),
      ("c25809010000000000000000", "2(h'010000000000000000'_0)", "18446744073709551616"),
      ("d80249010000000000000000", "2_0(h'010000000000000000')", "18446744073709551616"),
      ("8318181819f93e00", "[24, 25, 1.5]", "[24, 25, 1.5]"),
      ("c249010000000000000000", "18446744073709551616", "18446744073709551616"),
    ]
    for (hexValue, expected, plain) in cases {
      XCTAssertEqual(try notation(hexValue, marked), expected, hexValue)
      XCTAssertEqual(try notation(hexValue), plain, hexValue)
      // The indicators are dropped on the way back in, except on floats.
      let item = try CBORItem.decode(hex(hexValue))
      XCTAssertEqual(try CBORDiagnostic.parse(expected), item, expected)
      XCTAssertTrue(try CBORDiagnostic.parse(plain).hasSameEncoding(as: item), plain)
    }
    // Preferred floats are not marked unless every float is asked for.
    XCTAssertEqual(try notation("fb3ff199999999999a", marked), "1.1")
    XCTAssertEqual(
      try notation(
        "82f93e00fa3fc00000", .init(floatWidthIndicators: true, encodingIndicators: true)),
      "[1.5_1, 1.5_2]")
    // The item form knows float widths and nothing else.
    XCTAssertEqual(
      CBORDiagnostic.notation(
        for: try CBORItem.decode(hex("82fa3fc0000018ff")), options: marked),
      "[1.5_2, 255]")
  }

  func testSequences() throws {
    let sequence = CBORDiagnostic.Options(sequence: true)
    XCTAssertEqual(try notation("0102836161f5f6", sequence), "1, 2, [\"a\", true, null]")
    XCTAssertEqual(try notation("", sequence), "")
    XCTAssertEqual(try notation("9fff5fff", sequence), "[_ ], ''_")
    XCTAssertEqual(
      try notation("810102", .init(layout: .pretty(indent: 2), sequence: true)), "[\n  1\n],\n2")
    XCTAssertThrowsError(try notation("0102"))
    XCTAssertThrowsError(try notation(""))
    XCTAssertThrowsError(try notation("010283", sequence))
    XCTAssertEqual(CBORDiagnostic.notation(forSequence: [1, [2], "x"]), "1, [2], \"x\"")
    XCTAssertEqual(CBORDiagnostic.notation(forSequence: []), "")
    XCTAssertEqual(
      CBORDiagnostic.notation(forSequence: [[1], 2], options: .pretty), "[\n  1\n],\n2")
    XCTAssertEqual(try CBORDiagnostic.parseSequence("1, [2], \"x\""), [1, [2], "x"])
    XCTAssertEqual(try CBORDiagnostic.parseSequence("[\n  1\n],\n2"), [[1], 2])
    XCTAssertEqual(try CBORDiagnostic.parseSequence("1 2\n3,"), [1, 2, 3])
    XCTAssertEqual(try CBORDiagnostic.parseSequence(" / nothing / "), [])
    XCTAssertThrowsError(try CBORDiagnostic.parseSequence("1,,2"))
    XCTAssertThrowsError(try CBORDiagnostic.parseSequence(",1"))
  }

  // MARK: Pretty-printing

  /// {"a": 1, "b": [2, 3], "c": {}, "d": [_ ], "e": 1([4, {_ "x": h'01'}]),
  /// "f": (_ "x", "y")}
  private let nested =
    "a6" + "616101" + "6162820203" + "6163a0" + "61649fff" + "6165c18204bf61784101ff"
    + "61667f61786179ff"

  func testPrettyPrintingOfEncodedBytes() throws {
    XCTAssertEqual(
      try notation(nested, .pretty),
      """
      {
        "a": 1,
        "b": [
          2,
          3
        ],
        "c": {},
        "d": [_ ],
        "e": 1([
          4,
          {_
            "x": h'01'
          }
        ]),
        "f": (_ "x", "y")
      }
      """)
    XCTAssertEqual(
      try notation(nested),
      #"{"a": 1, "b": [2, 3], "c": {}, "d": [_ ], "e": 1([4, {_ "x": h'01'}]), "f": (_ "x", "y")}"#)
  }

  func testPrettyPrintingOfItems() throws {
    let item = try CBORItem.decode(hex(nested))
    XCTAssertEqual(
      CBORDiagnostic.notation(for: item, options: .init(layout: .pretty(indent: 4))),
      """
      {
          "a": 1,
          "b": [
              2,
              3
          ],
          "c": {},
          "d": [],
          "e": 1([
              4,
              {
                  "x": h'01'
              }
          ]),
          "f": "xy"
      }
      """)
    XCTAssertEqual(
      CBORDiagnostic.notation(for: [[1, [2]], [:]], options: .init(layout: .pretty(indent: 0))),
      "[\n[\n1,\n[\n2\n]\n],\n{}\n]")
    XCTAssertEqual(
      CBORDiagnostic.notation(for: [1], options: .init(layout: .pretty(indent: -3))), "[\n1\n]")
    XCTAssertEqual(CBORDiagnostic.notation(for: 1, options: .pretty), "1")
    XCTAssertEqual(CBORDiagnostic.notation(for: [], options: .pretty), "[]")
    XCTAssertEqual(
      CBORDiagnostic.notation(for: [[1: [2: 3]]: "k"], options: .pretty),
      "{\n  {\n    1: {\n      2: 3\n    }\n  }: \"k\"\n}")
    for options in [CBORDiagnostic.Options.pretty, .init(layout: .pretty(indent: 0))] {
      XCTAssertEqual(
        try CBORDiagnostic.parse(CBORDiagnostic.notation(for: item, options: options)), item)
      XCTAssertEqual(
        try CBORDiagnostic.parse(
          try CBORDiagnostic.notation(forEncoded: hex(nested), options: options)), item)
    }
  }

  func testPrettyPrintingWithEncodingIndicators() throws {
    XCTAssertEqual(
      try notation("98020118ff", .init(layout: .pretty(indent: 2), encodingIndicators: true)),
      "[_0\n  1,\n  255\n]")
  }

  // MARK: Deep nesting

  func testDeepNestingDoesNotRecurse() throws {
    let depth = 5_000
    let expected =
      String(repeating: "[", count: depth) + "0" + String(repeating: "]", count: depth)
    let bytes = Data(repeating: 0x81, count: depth) + Data([0x00])
    let limits = CBORLDDecodingLimits(maximumNestingDepth: depth)
    XCTAssertEqual(try CBORDiagnostic.notation(forEncoded: bytes, limits: limits), expected)
    XCTAssertEqual(
      try CBORDiagnostic.annotatedHex(bytes, limits: limits).split(separator: "\n").count,
      depth + 1)

    var item: CBORItem = 0
    for _ in 0..<depth { item = [item] }
    XCTAssertEqual(CBORDiagnostic.notation(for: item), expected)
    var tagged: CBORItem = 0
    for _ in 0..<depth { tagged = .tagged(1, tagged) }
    XCTAssertEqual(
      CBORDiagnostic.notation(for: tagged),
      String(repeating: "1(", count: depth) + "0" + String(repeating: ")", count: depth))
  }
}

/// A small deterministic generator, so that randomized tests repeat.
struct SplitMix64 {
  private var state: UInt64

  init(seed: UInt64) { state = seed }

  mutating func next() -> UInt64 {
    state &+= 0x9e37_79b9_7f4a_7c15
    var value = state
    value = (value ^ (value >> 30)) &* 0xbf58_476d_1ce4_e5b9
    value = (value ^ (value >> 27)) &* 0x94d0_49bb_1331_11eb
    return value ^ (value >> 31)
  }

  mutating func next(below bound: Int) -> Int {
    Int(next() % UInt64(bound))
  }
}
