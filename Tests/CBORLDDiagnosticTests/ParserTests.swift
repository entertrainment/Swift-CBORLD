import CBORLD
import Foundation
import XCTest

@testable import CBORLDDiagnostic

final class ParserTests: XCTestCase {
  private func parse(_ text: String) throws -> CBORItem {
    try CBORDiagnostic.parse(text)
  }

  private func float(_ bits: UInt64, _ width: CBORFloat.Width) -> CBORItem {
    .float(CBORFloat(bits: bits, width: width)!)
  }

  // MARK: Values

  func testIntegers() throws {
    XCTAssertEqual(try parse("0"), 0)
    XCTAssertEqual(try parse("-0"), 0)
    XCTAssertEqual(try parse("007"), 7)
    XCTAssertEqual(try parse("18446744073709551615"), .unsigned(UInt64.max))
    XCTAssertEqual(try parse("-18446744073709551616"), .negative(UInt64.max))
    XCTAssertEqual(try parse("-9223372036854775808"), CBORItem(Int64.min))
    XCTAssertEqual(try parse("0x10"), 16)
    XCTAssertEqual(try parse("0XfF"), 255)
    XCTAssertEqual(try parse("-0x01"), -1)
    XCTAssertEqual(try parse("0xffffffffffffffff"), .unsigned(UInt64.max))
    XCTAssertEqual(
      try parse("0x10000000000000000"), .tagged(2, .bytes(hex("010000000000000000"))))
    XCTAssertEqual(
      try parse("-0x10000000000000001"), .tagged(3, .bytes(hex("010000000000000000"))))
    XCTAssertEqual(
      try parse("18446744073709551616"), .tagged(2, .bytes(hex("010000000000000000"))))
    XCTAssertEqual(
      try parse("-18446744073709551617"), .tagged(3, .bytes(hex("010000000000000000"))))
    XCTAssertEqual(
      try parse("340282366920938463463374607431768211455"),
      .tagged(2, .bytes(Data(repeating: 0xff, count: 16))))
    // Encoding indicators on integers are accepted and dropped.
    XCTAssertEqual(try parse("1_0"), 1)
    XCTAssertEqual(try parse("-5_3"), -5)
    XCTAssertEqual(try parse("1_i"), 1)
  }

  func testFloats() throws {
    XCTAssertEqual(try parse("1.5"), 1.5)
    XCTAssertEqual(try parse("1.0"), float(0x3c00, .half))
    XCTAssertEqual(try parse("-0.0"), float(0x8000, .half))
    XCTAssertEqual(try parse("1e2"), 100.0)
    XCTAssertEqual(try parse("1E+2"), 100.0)
    XCTAssertEqual(try parse("25e-1"), 2.5)
    XCTAssertEqual(try parse("1.1"), float(0x3ff1_9999_9999_999a, .double))
    XCTAssertEqual(try parse("100000.0"), float(0x47c3_5000, .single))
    XCTAssertEqual(try parse("NaN"), float(0x7e00, .half))
    XCTAssertEqual(try parse("Infinity"), float(0x7c00, .half))
    XCTAssertEqual(try parse("-Infinity"), float(0xfc00, .half))
    XCTAssertEqual(try parse("1e-400"), 0.0)
  }

  func testFloatWidthIndicatorsAreHonoured() throws {
    XCTAssertEqual(try parse("1.5_1"), float(0x3e00, .half))
    XCTAssertEqual(try parse("1.5_2"), float(0x3fc0_0000, .single))
    XCTAssertEqual(try parse("1.5_3"), float(0x3ff8_0000_0000_0000, .double))
    XCTAssertEqual(try parse("-0.0_3"), float(0x8000_0000_0000_0000, .double))
    XCTAssertEqual(try parse("NaN_1"), float(0x7e00, .half))
    XCTAssertEqual(try parse("NaN_2"), float(0x7fc0_0000, .single))
    XCTAssertEqual(try parse("NaN_3"), float(0x7ff8_0000_0000_0000, .double))
    XCTAssertEqual(try parse("Infinity_2"), float(0x7f80_0000, .single))
    XCTAssertEqual(try parse("-Infinity_3"), float(0xfff0_0000_0000_0000, .double))
    XCTAssertEqual(try parse("[1.5_3, 1.5]"), [float(0x3ff8_0000_0000_0000, .double), 1.5])
    XCTAssertEqual(
      try parse("1.5_3").encoded(), hex("fb3ff8000000000000"))
    // A width that cannot hold the value exactly is an error, not a rounding.
    XCTAssertThrowsError(try parse("1.1_1"))
    XCTAssertThrowsError(try parse("1.1_2"))
    XCTAssertThrowsError(try parse("1e300_2"))
    XCTAssertThrowsError(try parse("1.5_0"))
    XCTAssertThrowsError(try parse("1.5_"))
    XCTAssertThrowsError(try parse("1.5_4"))
  }

  func testTextStrings() throws {
    XCTAssertEqual(try parse(#""""#), "")
    XCTAssertEqual(try parse(#""a\"b\\c\/d\b\f\n\r\t""#), "a\"b\\c/d\u{08}\u{0c}\n\r\t")
    XCTAssertEqual(try parse(#""\u00fc\u6C34\ud800\udd51""#), "\u{fc}\u{6c34}\u{10151}")
    XCTAssertEqual(try parse("\"\u{fc}\u{6c34}\u{10151}\""), "\u{fc}\u{6c34}\u{10151}")
    XCTAssertEqual(try parse(#""\u0000""#), "\u{0}")
    XCTAssertEqual(try parse("\"line\nbreak\""), "line\nbreak")
    XCTAssertEqual(try parse(#""it's""#), "it's")
    XCTAssertEqual(try parse(#""a"_1"#), "a")
  }

  func testByteStrings() throws {
    XCTAssertEqual(try parse("h''"), .bytes(Data()))
    XCTAssertEqual(try parse("h'01020304'"), .bytes(hex("01020304")))
    XCTAssertEqual(try parse("h'DEADbeef'"), .bytes(hex("deadbeef")))
    XCTAssertEqual(try parse("h' 01 02\n\t03 0 4 '"), .bytes(hex("01020304")))
    XCTAssertEqual(try parse("h'01'_0"), .bytes(hex("01")))
    // RFC 8949 section 8: 0x12345678 is b64'EjRWeA'.
    XCTAssertEqual(try parse("b64'EjRWeA'"), .bytes(hex("12345678")))
    XCTAssertEqual(try parse("b64'EjRWeA=='"), .bytes(hex("12345678")))
    XCTAssertEqual(try parse("b64'EjRW eA = ='"), .bytes(hex("12345678")))
    XCTAssertEqual(try parse("b64''"), .bytes(Data()))
    XCTAssertEqual(try parse("b64'AA'"), .bytes(hex("00")))
    XCTAssertEqual(try parse("b64'AAA'"), .bytes(hex("0000")))
    XCTAssertEqual(try parse("b64'AAAA'"), .bytes(hex("000000")))
    XCTAssertEqual(try parse("b64'+/-_'"), .bytes(hex("fbffbf")))
    XCTAssertEqual(
      try parse("b64'SGVsbG8sIHdvcmxkIQ=='"), .bytes(Data("Hello, world!".utf8)))
    XCTAssertEqual(try parse("'hello'"), .bytes(Data("hello".utf8)))
    XCTAssertEqual(try parse(#"'it\'s \u00fc'"#), .bytes(Data("it's \u{fc}".utf8)))
    XCTAssertEqual(try parse("''"), .bytes(Data()))
    XCTAssertEqual(try parse("(_ h'0102', h'030405')"), .bytes(hex("0102030405")))
    XCTAssertEqual(try parse("(_ 'ab', h'63', b64'ZA')"), .bytes(Data("abcd".utf8)))
    XCTAssertEqual(try parse("(_ \"strea\", \"ming\")"), "streaming")
    XCTAssertEqual(try parse("(_ \"only\" )"), "only")
  }

  func testContainersAndTags() throws {
    XCTAssertEqual(try parse("[]"), [])
    XCTAssertEqual(try parse("[ ]"), [])
    XCTAssertEqual(try parse("[1,2 , 3]"), [1, 2, 3])
    XCTAssertEqual(try parse("[1, [2, 3], [4, 5]]"), [1, [2, 3], [4, 5]])
    XCTAssertEqual(try parse("[1, 2,]"), [1, 2])
    XCTAssertEqual(try parse("{}"), [:])
    XCTAssertEqual(try parse(#"{"a": 1, "b": [2, 3]}"#), ["a": 1, "b": [2, 3]])
    XCTAssertEqual(try parse("{1: 2, 3: 4,}"), [1: 2, 3: 4])
    // Any item can be a key, and entries keep their order and duplicates.
    XCTAssertEqual(
      try parse("{[1]: {2: 3}, h'01': null, 1.5: true, -1: undefined}"),
      [[1]: [2: 3], .bytes(hex("01")): .null, 1.5: true, -1: .undefined])
    XCTAssertEqual(try parse("{2: 0, 1: 0, 2: 1}").mapValue?.map(\.key), [2, 1, 2])
    XCTAssertEqual(try parse("[_ 1, [_ ], {_ }, {_ 1: 2}]"), [1, [], [:], [1: 2]])
    XCTAssertEqual(try parse("[_1 1]"), [1])
    XCTAssertEqual(try parse("{_0 }"), [:])
    XCTAssertEqual(try parse("1(1363896240)"), .tagged(1, 1_363_896_240))
    XCTAssertEqual(try parse("0( \"x\" )"), .tagged(0, "x"))
    XCTAssertEqual(try parse("1(2(3([4])))"), .tagged(1, .tagged(2, .tagged(3, [4]))))
    XCTAssertEqual(try parse("18446744073709551615(0)"), .tagged(UInt64.max, 0))
    XCTAssertEqual(try parse("0x20(0)"), .tagged(32, 0))
    XCTAssertEqual(try parse("1_1(0)"), .tagged(1, 0))
  }

  func testSimpleValues() throws {
    XCTAssertEqual(try parse("true"), true)
    XCTAssertEqual(try parse("false"), false)
    XCTAssertEqual(try parse("null"), .null)
    XCTAssertEqual(try parse("undefined"), .undefined)
    XCTAssertEqual(try parse("simple(16)"), .simple(16))
    XCTAssertEqual(try parse("simple( 255 )"), .simple(255))
    XCTAssertEqual(try parse("simple(0)"), .simple(0))
    XCTAssertEqual(
      try parse("[simple(20), simple(21), simple(22), simple(23)]"),
      [false, true, .null, .undefined])
    for reserved in 24...31 {
      XCTAssertThrowsError(try parse("simple(\(reserved))"))
    }
    XCTAssertThrowsError(try parse("simple(256)"))
    XCTAssertThrowsError(try parse("simple(-1)"))
    XCTAssertThrowsError(try parse("simple()"))
    XCTAssertThrowsError(try parse("simple"))
  }

  func testCommentsAndWhitespace() throws {
    XCTAssertEqual(try parse("  \t\r\n 1 \n"), 1)
    XCTAssertEqual(try parse("/ leading / 1 / trailing /"), 1)
    XCTAssertEqual(
      try parse(
        """
        { / the key / 1: / the value / [2, / inside / 3] } # done
        """), [1: [2, 3]])
    XCTAssertEqual(
      try parse(
        """
        # a header
        [
          1,  # one
          2   # two
        ]
        """), [1, 2])
    XCTAssertEqual(try parse("1(/ content / 2 / end /)"), .tagged(1, 2))
    XCTAssertEqual(try parse("[//1]"), [1])
  }

  // MARK: Errors

  private func assertError(
    _ text: String, line: Int, column: Int, _ fragment: String,
    code: CBORLDErrorCode = .invalidInput, limits: CBORLDDecodingLimits = .init(),
    file: StaticString = #filePath, sourceLine: UInt = #line
  ) {
    XCTAssertThrowsError(
      try CBORDiagnostic.parse(text, limits: limits), text, file: file, line: sourceLine
    ) { error in
      guard let error = error as? CBORDiagnostic.ParseError else {
        return XCTFail("Not a ParseError: \(error)", file: file, line: sourceLine)
      }
      XCTAssertEqual(error.line, line, "line of: \(error)", file: file, line: sourceLine)
      XCTAssertEqual(error.column, column, "column of: \(error)", file: file, line: sourceLine)
      XCTAssertEqual(error.code, code, "\(error)", file: file, line: sourceLine)
      XCTAssertTrue(
        error.message.contains(fragment), "\(error.message) lacks \(fragment)", file: file,
        line: sourceLine)
    }
  }

  func testSyntaxErrorsCarryLineAndColumn() {
    assertError("", line: 1, column: 1, "Expected a data item")
    assertError("   ", line: 1, column: 4, "Expected a data item")
    assertError("[1, 2", line: 1, column: 1, "Unterminated array")
    assertError("{1: 2", line: 1, column: 1, "Unterminated map")
    assertError("[1 2]", line: 1, column: 4, "Expected ',' or ']'")
    assertError("[1,,2]", line: 1, column: 4, "Expected a data item")
    assertError("{1: 2 3: 4}", line: 1, column: 7, "Expected ',' or '}'")
    assertError("{\n  \"a\" 1\n}", line: 2, column: 7, "Expected ':'")
    assertError("{1}", line: 1, column: 3, "Expected ':'")
    assertError("{1:}", line: 1, column: 4, "Expected a data item")
    assertError("[\n1,\n  @]", line: 3, column: 3, "Expected a data item")
    assertError("1 2", line: 1, column: 3, "Unexpected text")
    assertError("]", line: 1, column: 1, "Expected a data item")
    assertError("foo", line: 1, column: 1, "Unknown identifier 'foo'")
    assertError("[true, nul]", line: 1, column: 8, "Unknown identifier 'nul'")
    assertError("True", line: 1, column: 1, "Unknown identifier")
    assertError("1(2", line: 1, column: 4, "Expected ')'")
    assertError("1(2, 3)", line: 1, column: 4, "Expected ')'")
    assertError("1 (2)", line: 1, column: 3, "Unexpected text")
    assertError("-1(2)", line: 1, column: 1, "tag number")
    assertError("18446744073709551616(0)", line: 1, column: 1, "tag number")
    assertError("1.5(0)", line: 1, column: 4, "Unexpected text")
    assertError("/ never closed", line: 1, column: 1, "Unterminated comment")
    assertError("1 / never closed", line: 1, column: 3, "Unterminated comment")
  }

  func testNumberErrors() {
    assertError("-", line: 1, column: 2, "Expected a digit")
    assertError("-x", line: 1, column: 2, "Expected a digit")
    assertError("-Inf", line: 1, column: 2, "Infinity")
    assertError("1.", line: 1, column: 3, "after the decimal point")
    assertError(".5", line: 1, column: 1, "Expected a data item")
    assertError("1e", line: 1, column: 3, "exponent")
    assertError("1e+", line: 1, column: 4, "exponent")
    assertError("0x", line: 1, column: 3, "hexadecimal digit")
    assertError("[1e999]", line: 1, column: 2, "out of range")
    assertError("1.1_1", line: 1, column: 1, "half-precision")
    assertError("1.1_2", line: 1, column: 1, "single-precision")
    assertError("1.5_9", line: 1, column: 4, "Unknown float width")
    assertError(
      String(repeating: "9", count: 1_025), line: 1, column: 1, "more than 1024 digits",
      code: .resourceLimit)
    assertError(
      "0x" + String(repeating: "f", count: 1_025), line: 1, column: 1, "more than 1024 digits",
      code: .resourceLimit)
    XCTAssertNoThrow(try parse(String(repeating: "9", count: 1_024)))
  }

  func testStringErrors() {
    assertError("\"abc", line: 1, column: 1, "Unterminated string")
    assertError("[\"abc\\", line: 1, column: 2, "Unterminated string")
    assertError("'abc", line: 1, column: 1, "Unterminated string")
    assertError(#""a\x""#, line: 1, column: 3, "Unknown escape")
    assertError(#""\u12""#, line: 1, column: 2, "four hexadecimal digits")
    assertError(#""\ud800""#, line: 1, column: 2, "high surrogate")
    assertError(#""\ud800\u0041""#, line: 1, column: 2, "high surrogate")
    assertError(#""\udc00""#, line: 1, column: 2, "low surrogate")
    assertError("h'012'", line: 1, column: 6, "even number")
    assertError("h'0g'", line: 1, column: 4, "hexadecimal digit")
    assertError("h'01", line: 1, column: 1, "Unterminated byte string")
    assertError("b64'A'", line: 1, column: 6, "truncated")
    assertError("b64'AA=A'", line: 1, column: 8, "base64 character")
    assertError("b64'AA='", line: 1, column: 8, "truncated or wrongly padded")
    assertError("b64'A*'", line: 1, column: 6, "base64 character")
    assertError("b64'AAAA", line: 1, column: 1, "Unterminated byte string")
    assertError("b32'AA'", line: 1, column: 1, "Base32")
    assertError("h32'AA'", line: 1, column: 1, "Base32")
    assertError("h", line: 1, column: 1, "Unknown identifier 'h'")
    assertError("(1)", line: 1, column: 2, "Expected '_'")
    assertError("(_ )", line: 1, column: 1, "does not say which kind")
    assertError("(_ \"a\", h'01')", line: 1, column: 9, "same type")
    assertError("(_ \"a\", 1)", line: 1, column: 9, "chunk must be")
    assertError("(_ (_ \"a\"))", line: 1, column: 4, "chunk must be")
    assertError("(_ \"a\" \"b\")", line: 1, column: 8, "Expected ',' or ')'")
    assertError("(_ \"a\"", line: 1, column: 1, "Unterminated chunk list")
  }

  func testColumnsCountCharacters() {
    // The two-byte and four-byte characters each take one column.
    assertError("\"\u{e9}\u{1f600}\" x", line: 1, column: 6, "Unexpected text")
    assertError(
      "[\"\u{6c34}\",\n \"\u{6c34}\" \u{6c34}]", line: 2, column: 6, "Expected ',' or ']'")
    assertError("1\r\n2", line: 2, column: 1, "Unexpected text")
  }

  func testErrorDescription() {
    XCTAssertThrowsError(try parse("[1,\n  ?]")) { error in
      XCTAssertEqual("\(error)", "line 2, column 3: Expected a data item.")
      XCTAssertEqual(error.localizedDescription, "line 2, column 3: Expected a data item.")
      XCTAssertEqual((error as? CBORDiagnostic.ParseError)?.utf8Offset, 6)
    }
  }

  // MARK: Limits

  func testNestingLimit() throws {
    func nested(_ depth: Int) -> String {
      String(repeating: "[", count: depth) + "0" + String(repeating: "]", count: depth)
    }
    XCTAssertNoThrow(try parse(nested(128)))
    assertError(nested(129), line: 1, column: 130, "Nesting", code: .resourceLimit)
    assertError(
      String(repeating: "[", count: 100_000), line: 1, column: 130, "Nesting",
      code: .resourceLimit)
    assertError(
      String(repeating: "1(", count: 100_000), line: 1, column: 259, "Nesting",
      code: .resourceLimit)
    assertError(
      String(repeating: "{0:", count: 100_000), line: 1, column: 386, "Nesting",
      code: .resourceLimit)
    let shallow = CBORLDDecodingLimits(maximumNestingDepth: 2)
    XCTAssertEqual(try CBORDiagnostic.parse("[1(2)]", limits: shallow), [.tagged(1, 2)])
    assertError("[1([2])]", line: 1, column: 5, "Nesting", code: .resourceLimit, limits: shallow)
    // The same depth rule as the decoder.
    XCTAssertNoThrow(try CBORItem.decode(hex("81c102"), limits: shallow))
    XCTAssertThrowsError(try CBORItem.decode(hex("81c18102"), limits: shallow))
    XCTAssertEqual(
      try CBORDiagnostic.parse(nested(300), limits: .init(maximumNestingDepth: 300)).arrayValue?
        .count, 1)
  }

  func testSizeLimits() throws {
    let two = CBORLDDecodingLimits(maximumContainerItems: 2)
    XCTAssertEqual(try CBORDiagnostic.parse("[1, 2]", limits: two), [1, 2])
    assertError("[1, 2, 3]", line: 1, column: 8, "Array", code: .resourceLimit, limits: two)
    assertError(
      "{1: 1, 2: 2, 3: 3}", line: 1, column: 14, "Map", code: .resourceLimit, limits: two)
    XCTAssertEqual(try CBORDiagnostic.parseSequence("1 2", limits: two), [1, 2])
    XCTAssertThrowsError(try CBORDiagnostic.parseSequence("1 2 3", limits: two)) { error in
      XCTAssertEqual((error as? CBORDiagnostic.ParseError)?.code, .resourceLimit)
    }
    let small = CBORLDDecodingLimits(maximumInputBytes: 4)
    XCTAssertEqual(try CBORDiagnostic.parse("[10]", limits: small), [10])
    assertError("[100]", line: 1, column: 1, "limit", code: .resourceLimit, limits: small)
    // The limit is in UTF-8 bytes, not characters.
    assertError("\"\u{6c34}\"", line: 1, column: 1, "limit", code: .resourceLimit, limits: small)
    assertError(
      "1", line: 1, column: 1, "negative", code: .resourceLimit,
      limits: .init(maximumNestingDepth: -1))
  }

  func testDuplicateMapKeys() throws {
    let strict = CBORLDDecodingLimits(rejectDuplicateMapKeys: true)
    XCTAssertEqual(try parse("{1: 2, 1: 3}").mapValue?.count, 2)
    XCTAssertNoThrow(try CBORDiagnostic.parse("{1: 2, 3: 4, \"1\": 5}", limits: strict))
    assertError("{1: 2, 1: 3}", line: 1, column: 8, "Duplicate", limits: strict)
    assertError("{1: 2, 0x01: 3}", line: 1, column: 8, "Duplicate", limits: strict)
    // The same value in another float width is the same key.
    assertError("{1.5: 2, 1.5_3: 3}", line: 1, column: 10, "Duplicate", limits: strict)
    assertError(
      "[{\"a\": {}, \"b\": {2: 0, 2: 0}}]", line: 1, column: 24, "Duplicate", limits: strict)
    // Indefinite-length markers do not depend on the limits: the result is
    // definite length either way.
    XCTAssertEqual(try CBORDiagnostic.parse("[_ 1]", limits: .strict), [1])
  }
}
