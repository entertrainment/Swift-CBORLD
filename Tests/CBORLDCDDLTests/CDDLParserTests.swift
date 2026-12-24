import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// The productions of RFC 8610 Appendix B, one test per feature, and the
/// positions parse errors report.
final class CDDLParserTests: XCTestCase {
  // MARK: Rules

  func testRuleNamesAreListedInOrderOfFirstDefinition() throws {
    let schema = try CDDLSchema(
      """
      first = second / third
      second = 1
      third = 2
      first /= 3
      """)
    XCTAssertEqual(schema.ruleNames, ["first", "second", "third"])
    XCTAssertEqual(schema.rootRuleName, "first")
  }

  func testTypeChoiceAssignmentExtendsARule() {
    let cddl = """
      attire = "bow tie" / "necktie"
      attire /= "swimwear"
      """
    assertValid(cddl, "bow tie")
    assertValid(cddl, "swimwear")
    assertInvalid(cddl, "hat")
  }

  func testGroupChoiceAssignmentExtendsARule() {
    let cddl = """
      address = { delivery }
      delivery = ( street: tstr )
      delivery //= ( po-box: uint )
      """
    assertValid(cddl, ["street": "x"])
    assertValid(cddl, ["po-box": 4])
    assertInvalid(cddl, ["street": "x", "po-box": 4])
  }

  func testChoiceAssignmentMayComeFirst() {
    // RFC 8610 section 2.2.2: no need to create a name with "=" first.
    assertValid("t /= 1\nt /= 2", 2)
    assertValid("m = { g }\ng //= ( a: 1 )\ng //= ( b: 2 )", ["b": 2])
  }

  func testGroupChoiceAssignmentAfterATypeAliasOfAGroup() {
    let cddl = """
      m = { g }
      g = h
      h = ( a: 1 )
      g //= ( b: 2 )
      """
    assertValid(cddl, ["a": 1])
    assertValid(cddl, ["b": 2])
    assertInvalid(cddl, ["c": 3])
  }

  func testIdenticalRedefinitionIsAccepted() {
    // RFC 8610 Appendix C: an error only "if the name was already defined
    // with a different expression".
    assertValid("a = [int, tstr]\na = [ int , tstr ]", [1, "x"])
    assertParseError("a = 1\na = 2", line: 2, column: 1, contains: "already defined")
    assertParseError("a /= 1\na = 1", line: 2, column: 1, contains: "already defined")
  }

  func testChoiceAssignmentMustMatchTheKindOfRule() {
    assertParseError("g = ( a: 1 )\ng /= 3", line: 2, column: 1, contains: "is a group")
  }

  func testPreludeNamesCannotBeGivenAnotherDefinition() {
    assertParseError("uint = tstr", line: 1, column: 1, contains: "standard prelude")
    assertParseError("a = 1\nint /= tstr", line: 2, column: 1, contains: "standard prelude")
    // Repeating the prelude's own definition is harmless.
    assertValid("uint = #0", 3)
  }

  func testSeveralRulesOnOneLine() {
    assertValid("t = [a, b] a = 1 b = 2", [1, 2])
  }

  // MARK: Whitespace, comments, names

  func testCommentsAndLineEnds() {
    assertValid("; leading comment\r\na = [ ; inside\r\n  int, ; trailing\r\n]\r\n; end", [1])
    assertValid("a\t=\t[\tint\t]", [1])
    assertValid("a = 1 ; comment at the end without a newline", 1)
  }

  func testNameCharacters() {
    let cddl = """
      top = [tcp.throughput, udp-rate_2, @at, _under, $sock, A1]
      tcp.throughput = 1
      udp-rate_2 = 2
      @at = 3
      _under = 4
      $sock /= 5
      A1 = 6
      """
    assertValid(cddl, [1, 2, 3, 4, 5, 6])
    // Names are case sensitive.
    assertParseError("a = B\nb = 1", line: 1, column: 5, contains: "Undefined name 'B'")
    // A name cannot end in '-' or '.'.
    assertParseError("a- = 1", line: 1, column: 2)
    assertParseError("9a = 1", line: 1, column: 1, contains: "rule name")
  }

  // MARK: Choices and groups

  func testTypeChoiceBindsTighterThanGroupChoice() {
    // RFC 8610 section 3.11.
    let cddl = """
      t = [group1]
      group1 = (a / b // c / d)
      a = 1 b = 2 c = 3 d = 4
      """
    for value in 1...4 { assertValid(cddl, [CBORItem(Int64(value))]) }
    assertInvalid(cddl, [5])
    assertInvalid(cddl, [1, 3])
  }

  func testOccurrenceAttachesToTheFirstGroupChoiceOnly() {
    // RFC 8610 section 3.11, group2.
    let cddl = """
      t = {group2}
      group2 = (? ab: a / b // cd: c / d)
      a = 1 b = 2 c = 3 d = 4
      """
    assertValid(cddl, [:])
    assertValid(cddl, ["ab": 2])
    assertValid(cddl, ["cd": 4])
    assertInvalid(cddl, ["cd": 1])
    assertInvalid(cddl, ["ab": 1, "cd": 3])
  }

  func testOccurrenceCoversATypeChoice() {
    // RFC 8610 section 3.11, group3 and group4.
    let group3 = "t = [group3]\ngroup3 = (+ a / b / c)\na = 1 b = 2 c = 3"
    assertValid(group3, [1, 3, 2, 2])
    assertInvalid(group3, [])
    let group4 = "t = [group4]\ngroup4 = (+ a // b / c)\na = 1 b = 2 c = 3"
    assertValid(group4, [1, 1, 1])
    assertValid(group4, [3])
    assertInvalid(group4, [1, 3])
    let group4a = "t = [group4a]\ngroup4a = ((+ a) // (b / c))\na = 1 b = 2 c = 3"
    assertValid(group4a, [1, 1])
    assertValid(group4a, [2])
    assertInvalid(group4a, [2, 2])
  }

  func testCommasAreOptional() {
    assertValid("a = [int tstr bool]", [1, "x", true])
    assertValid("a = [int, tstr, bool,]", [1, "x", true])
    assertValid("a = { x: int y: tstr }", ["x": 1, "y": "z"])
    assertParseError("a = [int,, tstr]", line: 1, column: 10)
  }

  func testParenthesizedTypeAndGroup() {
    assertValid("a = (int / tstr)", "x")
    assertValid("a = [(int / tstr)]", [1])
    assertValid("a = [(int, tstr)]", [1, "x"])
    assertValid("a = [((int, tstr))]", [1, "x"])
    assertValid("a = [2*2 (int, tstr)]", [1, "x", 2, "y"])
    assertValid("a = [(int / tstr) .within any]", [1])
    // A parenthesized type as a member key.
    assertValid("a = { (1 / 2) => tstr }", [2: "x"])
    assertParseError("a = [(int, tstr) .. 3]", line: 1, column: 18)
  }

  // MARK: Occurrences

  func testOccurrenceIndicators() {
    assertValid("a = [? int]", [])
    assertValid("a = [? int]", [1])
    assertInvalid("a = [? int]", [1, 2])
    assertValid("a = [* int]", [])
    assertValid("a = [* int]", [1, 2, 3])
    assertInvalid("a = [+ int]", [])
    assertValid("a = [+ int]", [1])
    assertValid("a = [2*3 int]", [1, 2])
    assertValid("a = [2*3 int]", [1, 2, 3])
    assertInvalid("a = [2*3 int]", [1])
    assertInvalid("a = [2*3 int]", [1, 2, 3, 4])
    assertValid("a = [2* int]", [1, 2, 3, 4])
    assertInvalid("a = [2* int]", [1])
    assertValid("a = [*2 int]", [])
    assertValid("a = [*2 int]", [1, 2])
    assertInvalid("a = [*2 int]", [1, 2, 3])
    // Bounds may be hexadecimal or binary like any uint.
    assertValid("a = [0x2*0b11 int]", [1, 2, 3])
    assertInvalid("a = [0x2*0b11 int]", [1])
    // "1*1" and a lower bound above the upper bound.
    assertValid("a = [1*1 int]", [1])
    assertInvalid("a = [3*2 int]", [1, 2])
    assertInvalid("a = [3*2 int]", [1, 2, 3])
  }

  func testOccurrenceVersusValue() {
    // With nothing after it, the number is the entry and not a bound.
    assertValid("a = [*3]", [3, 3])
    assertInvalid("a = [*3]", [2])
    assertValid("a = [2*3]", [3, 3])
    assertValid("a = [2 3]", [2, 3])
    assertValid("a = [* 3 int]", [3, 3, 5])
  }

  // MARK: Member keys

  func testMemberKeyForms() {
    // bareword, text value, integer value, type with "=>".
    let cddl = """
      a = { bare: 1, "quoted key": 2, 3: 3, -4: 4, tstr => 5 }
      """
    assertValid(cddl, ["bare": 1, "quoted key": 2, 3: 3, -4: 4, "x": 5])
    assertInvalid(cddl, ["bare": 1, "quoted key": 2, 3: 3, -4: 4])
    // A bareword is a text key even when it spells a type name.
    assertValid("a = { tstr: int }", ["tstr": 1])
    assertInvalid("a = { tstr: int }", ["other": 1])
    assertValid("a = { tstr => int }", ["other": 1])
    // Byte string and float values as keys.
    assertValid("a = { h'01': int, 1.5: int }", [bytes(1): 1, 1.5: 2])
    assertParseError("a = { (1 / 2): int }", line: 1, column: 14, contains: "'=>'")
    assertParseError("a = { b<int>: int }\nb<t> = t", line: 1, column: 13, contains: "'=>'")
    assertParseError("a = { 1 ^ int }", line: 1, column: 11, contains: "'=>'")
  }

  func testMemberKeysAreDocumentationInArrays() {
    assertValid("a = [x: int, \"y\": tstr, 3: bool, tstr => nil]", [1, "s", true, nil])
  }

  // MARK: Literals

  func testIntegerLiterals() {
    assertValid("a = 10", 10)
    assertValid("a = 0", 0)
    assertValid("a = -0", 0)
    assertValid("a = -10", -10)
    assertValid("a = 0x1F", 31)
    assertValid("a = 0X1f", 31)
    assertValid("a = -0x10", -16)
    assertValid("a = 0b101", 5)
    assertValid("a = 18446744073709551615", .unsigned(.max))
    assertValid("a = 0xffffffffffffffff", .unsigned(.max))
    assertValid("a = -18446744073709551616", .negative(.max))
    assertValid("a = -0x10000000000000000", .negative(.max))
    assertInvalid("a = 10", 11)
    assertInvalid("a = 10", 10.0)
    assertInvalid("a = -10", 10)
    assertParseError("a = 18446744073709551616", line: 1, column: 5)
    assertParseError("a = -18446744073709551617", line: 1, column: 6)
    assertParseError("a = 012", line: 1, column: 5, contains: "leading zero")
    assertParseError("a = 0x", line: 1, column: 7)
    assertParseError("a = 0b2", line: 1, column: 7)
    assertParseError("a = -", line: 1, column: 6)
  }

  func testFloatLiterals() {
    assertValid("a = 1.5", 1.5)
    assertValid("a = 1.5", float64(1.5))
    assertValid("a = -1.5", -1.5)
    assertValid("a = 1e3", 1000.0)
    assertValid("a = 1E3", 1000.0)
    assertValid("a = 1.5e-1", 0.15)
    assertValid("a = 2e+2", 200.0)
    assertValid("a = 123456789012345678901234567890.0", 123456789012345678901234567890.0)
    // hexfloat = ["-"] "0x" 1*HEXDIG ["." 1*HEXDIG] "p" exponent
    assertValid("a = 0x1p3", 8.0)
    assertValid("a = 0x1.8p1", 3.0)
    assertValid("a = -0x1p-1", -0.5)
    // "1e3" is a float and does not include the integer (section 2.2.1).
    assertInvalid("a = 1e3", 1000)
    assertInvalid("a = 1.5", 2.5)
    assertParseError("a = 01.5", line: 1, column: 5, contains: "leading zero")
  }

  func testTextLiterals() {
    assertValid(#"a = "plain""#, "plain")
    assertValid(#"a = """#, "")
    assertValid(#"a = "q\"b\\s\/n\nt\tr\rb\bf\f""#, "q\"b\\s/n\nt\tr\rb\u{08}f\u{0c}")
    assertValid(#"a = "\u00e9\u20AC""#, "\u{e9}\u{20ac}")
    assertValid(#"a = "\ud83d\ude00""#, "\u{1f600}")
    assertValid("a = \"caf\u{e9} \u{1f600}\"", "caf\u{e9} \u{1f600}")
    assertValid(#"a = "it's""#, "it's")
    assertParseError(#"a = "\q""#, line: 1, column: 6, contains: "escape")
    assertParseError(#"a = "\ud83d""#, line: 1, column: 6, contains: "surrogate")
    assertParseError(#"a = "\u12""#, line: 1, column: 6)
    assertParseError("a = \"open", line: 1, column: 5, contains: "not closed")
    assertParseError("a = \"line\nbreak\"", line: 1, column: 10, contains: "control character")
  }

  func testTextLiteralsCompareByBytesNotByCanonicalEquivalence() {
    // U+00E9 and U+0065 U+0301 are equal Swift strings; CDDL does no
    // normalization (RFC 8610 section 3.1).
    let composed = "\u{e9}"
    let decomposed = "e\u{301}"
    XCTAssertEqual(composed, decomposed)
    assertValid("a = \"\(composed)\"", .text(composed))
    assertInvalid("a = \"\(composed)\"", .text(decomposed))
    assertValid("a = { \"\(composed)\": int }", [.text(composed): 1])
    assertInvalid("a = { \"\(composed)\": int }", [.text(decomposed): 1])
    // A bareword is ASCII; other text keys are written as strings.
    assertParseError("a = { \(composed): int }", line: 1, column: 7)
    // Two rules whose literals differ only in normalization are different.
    assertParseError("a = \"\(composed)\"\na = \"\(decomposed)\"", line: 2, column: 1)
  }

  func testByteStringLiterals() {
    assertValid("a = 'abc'", .bytes(Data("abc".utf8)))
    assertValid(#"a = 'it\'s \u00e9'"#, .bytes(Data("it's \u{e9}".utf8)))
    assertValid("a = ''", .bytes(Data()))
    assertValid("a = h'0102ff'", bytes(1, 2, 0xff))
    assertValid("a = h'01 02\n  FF ; comment\n 10'", bytes(1, 2, 0xff, 0x10))
    assertValid("a = h''", .bytes(Data()))
    assertValid("a = b64'AQL/'", bytes(1, 2, 0xff))
    assertValid("a = b64'AQL_'", bytes(1, 2, 0xff))
    assertValid("a = b64'AQI='", bytes(1, 2))
    assertValid("a = b64'AQI'", bytes(1, 2))
    assertValid("a = b64'AQ=='", bytes(1))
    assertValid("a = b64'A Q\n L /'", bytes(1, 2, 0xff))
    // An unprefixed byte string may span lines.
    assertValid("a = 'x\ny'", .bytes(Data("x\ny".utf8)))
    assertInvalid("a = 'abc'", "abc")
    assertInvalid("a = h'01'", bytes(2))
    assertParseError("a = h'012'", line: 1, column: 6, contains: "even number")
    assertParseError("a = h'0g'", line: 1, column: 6, contains: "hexadecimal")
    assertParseError("a = b64'A'", line: 1, column: 8, contains: "base64")
    assertParseError("a = b64'A*=='", line: 1, column: 8, contains: "base64")
    assertParseError("a = 'open", line: 1, column: 5, contains: "not closed")
    // "h" and "b64" are still ordinary names when no quote follows.
    assertValid("a = [h, b64]\nh = 1\nb64 = 2", [1, 2])
  }

  // MARK: Ranges

  func testRangeOperators() {
    assertValid("a = 1..3", 3)
    assertInvalid("a = 1...3", 3)
    assertValid("a = 1 .. 3", 1)
    assertValid("a = 1.5..2.5", 2.5)
    assertInvalid("a = 1.5...2.5", 2.5)
    assertValid("a = 0x10..0x20", 0x18)
    assertValid("a = -5..-1", -3)
    // Only one operator per type1.
    assertParseError("a = 1..3..5", line: 1, column: 9)
  }

  // MARK: Representation types

  func testTagAndMajorTypeSyntax() {
    assertValid("a = #6.32(tstr)", .tagged(32, "x"))
    assertValid("a = #6(tstr)", .tagged(99, "x"))
    assertValid("a = #6.0x20(tstr)", .tagged(32, "x"))
    assertValid("a = #6.32", .tagged(32, 5))
    assertValid("a = #6", .tagged(7, 5))
    assertValid("a = #0", 5)
    assertValid("a = #7.21", true)
    assertValid("a = #", [1, 2])
    assertValid("a = [#, #]", [1, "x"])
    assertParseError("a = #8", line: 1, column: 6, contains: "0...7")
    assertParseError("a = #12", line: 1, column: 5, contains: "single digit")
    assertParseError("a = #7.28", line: 1, column: 5, contains: "Additional information")
    assertParseError("a = #2.32", line: 1, column: 5, contains: "Additional information")
    assertParseError("a = #6.32(tstr", line: 1, column: 15)
  }

  // MARK: Generics, unwrap, enumeration, sockets

  func testGenericSyntax() {
    let cddl = """
      messages = message<"reboot", "now"> / message< "sleep" , 1..100 >
      message<t, v> = {type: t, value: v}
      """
    assertValid(cddl, ["type": "reboot", "value": "now"])
    assertValid(cddl, ["type": "sleep", "value": 50])
    assertInvalid(cddl, ["type": "sleep", "value": 500])
    assertParseError(
      "a = b<int>\nb<t, u> = [t, u]", line: 1, column: 5, contains: "generic argument")
    assertParseError("a = b\nb<t> = [t]", line: 1, column: 5, contains: "generic argument")
    assertParseError("a<t> = t<int>", line: 1, column: 8, contains: "Generic parameter 't'")
    assertParseError("a<t, t> = t", line: 1, column: 6, contains: "declared twice")
    assertParseError("a<t = t", line: 1, column: 5)
    assertParseError(
      "a<t> = [t]\na<u> /= [u, u]", line: 2, column: 1, contains: "generic parameters")
  }

  func testUnwrapEnumerationAndSocketSyntax() {
    assertValid("a = [~b, bool]\nb = [int, tstr]", [1, "x", true])
    assertValid("a = [~ b]\nb = [int]", [1])
    assertValid("a = &(x: 1, y: 2)", 2)
    assertValid("a = & (x: 1, y: 2)", 1)
    assertValid("a = &g\ng = (x: 1, y: 2)", 2)
    assertValid("a = $ext / int\n$ext /= tstr", "x")
    assertValid("a = { * $$ext }\n$$ext //= ( x: int )", ["x": 1])
    assertValid("a = { * $$unplugged }", [:])
  }

  func testControlOperatorSyntax() throws {
    // Any ".id" is a control operator to the parser; what it means is the
    // validator's business.
    let schema = try CDDLSchema("a = tstr .future-operator 3\nb = tstr .size 3")
    XCTAssertEqual(schema.ruleNames, ["a", "b"])
    assertParseError("a = tstr .size", line: 1, column: 15)
    assertParseError("a = tstr . size 3", line: 1, column: 10)
  }

  // MARK: Errors

  func testEmptyInputIsAnError() {
    assertParseError("", line: 1, column: 1, contains: "at least one rule")
    assertParseError("  ; only a comment\n", line: 2, column: 1, contains: "at least one rule")
  }

  func testErrorsReportLineAndColumn() {
    assertParseError("a = ", line: 1, column: 5, contains: "Expected a type")
    assertParseError("a = 1\nb = [int\nc = 2", line: 3, column: 3)
    assertParseError("a = 1\n\n  b = unknown-thing", line: 3, column: 7, contains: "Undefined name")
    assertParseError("a = {\n  x: int,\n  y: [tstr\n}", line: 4, column: 1, contains: "']'")
    assertParseError("a 1", line: 1, column: 3, contains: "'='")
    assertParseError("a = 1 )", line: 1, column: 7, contains: "rule name")
    assertParseError("a = [1, 2", line: 1, column: 10, contains: "']'")
    assertParseError("a = { x: }", line: 1, column: 10, contains: "Expected a type")
    assertParseError("a = ~", line: 1, column: 6)
    assertParseError("a = &", line: 1, column: 6)
    assertParseError("a = b<", line: 1, column: 7)
  }

  func testColumnsCountUnicodeScalars() {
    // The text literal holds two scalars that take seven UTF-8 bytes.
    let error = assertParseError("a = \"\u{e9}\u{1f600}\" b = nope", line: 1)
    XCTAssertEqual(error?.column, 14)
    XCTAssertEqual(error?.description, "1:14: Undefined name 'nope'.")
  }

  func testParseErrorIsALocalizedError() {
    let error = assertParseError("a = b")
    XCTAssertEqual(error?.message, "Undefined name 'b'.")
    XCTAssertEqual((error as (any Error)?)?.localizedDescription, "1:5: Undefined name 'b'.")
  }

  func testUndefinedNamesAreReportedWhereverTheyAppear() {
    assertParseError("a = [b]", line: 1, column: 6, contains: "'b'")
    assertParseError("a = { b => int }", line: 1, column: 7, contains: "'b'")
    assertParseError("a = { x: b }", line: 1, column: 10, contains: "'b'")
    assertParseError("a = ~b", line: 1, column: 5, contains: "'b'")
    assertParseError("a = &b", line: 1, column: 5, contains: "'b'")
    assertParseError("a = #6.1(b)", line: 1, column: 10, contains: "'b'")
    assertParseError("a = int .size b", line: 1, column: 5, contains: "'b'")
    assertParseError("a = 1 .. b", line: 1, column: 5, contains: "'b'")
    assertParseError("a = c<b>\nc<t> = t", line: 1, column: 7, contains: "'b'")
    assertParseError("a = &(x: b)", line: 1, column: 10, contains: "'b'")
    // A generic parameter is in scope only in its own rule.
    assertParseError("a<t> = t\nb = t", line: 2, column: 5, contains: "'t'")
  }
}
