import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// Control operators of RFC 8610 section 3.8 and RFC 9165.
final class CDDLControlTests: XCTestCase {
  private func encoded(_ item: CBORItem) -> CBORItem {
    .bytes((try? item.encoded()) ?? Data())
  }

  // MARK: .size

  func testSizeOfByteStrings() {
    // RFC 8610 Figure 8.
    let cddl = """
      full-address = [[+ label], ip4, ip6]
      ip4 = bstr .size 4
      ip6 = bstr .size 16
      label = bstr .size (1..63)
      """
    let ip4 = bytes(192, 0, 2, 1)
    let ip6 = CBORItem.bytes(Data(repeating: 1, count: 16))
    assertValid(cddl, [[bytes(1), bytes(1, 2)], ip4, ip6])
    assertInvalid(cddl, [[bytes(1)], bytes(192, 0, 2), ip6])
    assertInvalid(cddl, [[bytes(1)], ip4, ip4])
    assertInvalid(cddl, [[.bytes(Data())], ip4, ip6])
    assertInvalid(cddl, [[.bytes(Data(repeating: 0, count: 64))], ip4, ip6])
    assertValid(cddl, .bytes(Data(repeating: 0, count: 63)), rule: "label")
  }

  func testSizeOfTextCountsBytes() {
    assertValid("a = tstr .size 3", "abc")
    assertInvalid("a = tstr .size 3", "abcd")
    // "é" is two bytes in UTF-8.
    assertValid("a = tstr .size 2", "\u{e9}")
    assertInvalid("a = tstr .size 1", "\u{e9}")
    assertValid("a = tstr .size (0..2)", "")
    // The target must match too.
    assertInvalid("a = tstr .size 3", bytes(1, 2, 3))
  }

  func testSizeOfUnsignedIntegers() {
    // RFC 8610 Figure 9.
    assertValid("a = uint .size 1", 255)
    assertInvalid("a = uint .size 1", 256)
    assertValid("a = uint .size 3", 16_777_215)
    assertInvalid("a = uint .size 3", 16_777_216)
    assertValid("a = uint .size 8", .unsigned(.max))
    assertValid("a = uint .size 0", 0)
    assertInvalid("a = uint .size 0", 1)
    assertInvalid("a = uint .size 2", -1)
    // Only a single byte count is defined for integers.
    assertInvalid("a = uint .size (1..2)", 5, kind: .unsupported)
    // Not defined for other kinds of item.
    let errors = assertInvalid("a = any .size 2", [1, 2])
    XCTAssertTrue(errors.first?.message.contains("'.size' applies to") ?? false)
    assertInvalid("a = any .size 2", -1)
  }

  // MARK: .bits

  func testBits() {
    // RFC 8610 Figure 10.
    let cddl = "rwxbits = uint .bits rwx\nrwx = &(r: 2, w: 1, x: 0)"
    for value in 0...7 { assertValid(cddl, CBORItem(Int64(value))) }
    assertInvalid(cddl, 8)
    assertInvalid(cddl, 9)
    assertInvalid(cddl, "x")
    // In a byte string, bit n is (str[n >> 3] & (1 << (n & 7))).
    assertValid("a = bstr .bits (0 / 9)", bytes(0x01, 0x02))
    assertInvalid("a = bstr .bits (0 / 9)", bytes(0x02, 0x02))
    assertInvalid("a = bstr .bits (0 / 9)", bytes(0x01, 0x01))
    assertValid("a = bstr .bits (0..7)", bytes(0xff))
    assertInvalid("a = bstr .bits (0..7)", bytes(0xff, 0x01))
    assertValid("a = uint .bits 63", .unsigned(1 << 63))
    assertInvalid("a = any .bits 0", 1.5)
  }

  // MARK: .regexp

  func testRegexp() {
    // RFC 8610 Figure 11.
    let cddl = #"nai = tstr .regexp "[A-Za-z0-9]+@[A-Za-z0-9]+(\\.[A-Za-z0-9]+)+""#
    assertValid(cddl, "N1@CH57HF.4Znqe0.dYJRN.igjf")
    assertInvalid(cddl, "N1@CH57HF")
    // The whole string must match.
    assertInvalid(cddl, "x N1@CH57HF.4Znqe0")
    assertInvalid(cddl, "N1@CH57HF.4Znqe0 x")
    assertValid(#"a = tstr .regexp "a|b""#, "b")
    assertInvalid(#"a = tstr .regexp "a|b""#, "ab")
    assertInvalid(#"a = tstr .regexp "a|b""#, "xb")
    assertValid(#"a = tstr .regexp "[0-9]{4}-[0-9]{2}""#, "2026-12")
    assertInvalid(#"a = tstr .regexp "[0-9]{4}-[0-9]{2}""#, "2026-1")
    assertValid(#"a = tstr .regexp """#, "")
    assertInvalid(#"a = tstr .regexp """#, "x")
    assertValid("a = tstr .regexp pattern\npattern = \"x+\"", "xxx")
    assertInvalid("a = tstr .regexp \"x+\"", bytes(0x78))
    assertInvalid("a = any .regexp \"x+\"", 5)
  }

  func testRegexpSchemaErrors() {
    var errors = assertInvalid(#"a = tstr .regexp "(""#, "x", kind: .schema)
    XCTAssertTrue(errors.first?.message.contains("NSRegularExpression") ?? false)
    errors = assertInvalid("a = tstr .regexp 5", "x", kind: .schema)
    XCTAssertTrue(errors.first?.message.contains("text string") ?? false)
  }

  // MARK: .cbor and .cborseq

  func testCbor() {
    let cddl = "a = bytes .cbor inner\ninner = { id: uint, ? tags: [* tstr] }"
    assertValid(cddl, encoded(["id": 1]))
    assertValid(cddl, encoded(["id": 1, "tags": ["x"]]))
    assertInvalid(cddl, encoded(["id": "x"]))
    // Not CBOR at all, trailing bytes, and the wrong kind of item.
    assertInvalid(cddl, bytes(0xff))
    assertInvalid(cddl, bytes(0xa0, 0x00))
    assertInvalid(cddl, ["id": 1])
    assertInvalid(cddl, "text")

    let errors = assertInvalid(
      "outer = [bytes .cbor inner]\ninner = [* int]", [encoded([1, "two"])])
    XCTAssertEqual(errors.first?.path, "/0/(cbor)/1")
    XCTAssertEqual(errors.first?.rule, "inner")
  }

  func testCborSeq() {
    let cddl = "a = bytes .cborseq [* int]"
    assertValid(cddl, .bytes(Data()))
    assertValid(cddl, bytes(0x01, 0x02, 0x18, 0x64))
    assertInvalid(cddl, bytes(0x01, 0x61, 0x78))
    assertInvalid(cddl, bytes(0x01, 0x18))
    assertValid("a = bytes .cborseq [int, tstr]", bytes(0x01, 0x61, 0x78))
    assertInvalid("a = bytes .cborseq [int, tstr]", bytes(0x01))
    assertInvalid(cddl, [1, 2])
  }

  func testEmbeddedDecodingLimitsApply() throws {
    let schema = try CDDLSchema("a = bytes .cbor any")
    var limits = CDDLValidationLimits()
    limits.embeddedDecodingLimits.maximumNestingDepth = 2
    XCTAssertTrue(schema.validate(encoded([[1]]), limits: limits).isValid)
    let result = schema.validate(encoded([[[[1]]]]), limits: limits)
    XCTAssertFalse(result.isValid)
    XCTAssertTrue(
      result.errors.first?.message.contains("not one well-formed CBOR data item") ?? false)
    XCTAssertTrue(schema.validate(encoded([[[[1]]]])).isValid)
  }

  // MARK: .within and .and

  func testWithinAndAnd() {
    // RFC 8610 section 3.8.5.
    let cddl = """
      message = $message .within message-structure
      message-structure = [message_type, *message_option]
      message_type = 0..255
      message_option = any

      $message /= [3, dough: text, topping: [* text]]
      $message /= [4, noodles: text, sauce: text, parmesan: bool]
      """
    assertValid(cddl, [3, "thin", ["basil"]])
    assertValid(cddl, [4, "penne", "pesto", true])
    assertInvalid(cddl, [5, "x"])
    assertInvalid(cddl, [3, "thin"])
    for name in ["and", "within"] {
      assertValid("a = int .\(name) (0..10)", 5)
      assertInvalid("a = int .\(name) (0..10)", 11)
      assertInvalid("a = tstr .\(name) (0..10)", 5)
      assertInvalid("a = [* int] .\(name) [2*2 any]", [1])
      assertValid("a = [* int] .\(name) [2*2 any]", [1, 2])
    }
  }

  // MARK: Comparisons

  func testOrderingControls() {
    assertValid("a = int .lt 5", 4)
    assertInvalid("a = int .lt 5", 5)
    assertValid("a = int .le 5", 5)
    assertInvalid("a = int .le 5", 6)
    assertValid("a = int .gt 5", 6)
    assertInvalid("a = int .gt 5", 5)
    assertValid("a = int .ge 5", 5)
    assertInvalid("a = int .ge 5", 4)
    assertValid("a = int .gt -3", -2)
    assertInvalid("a = int .gt -3", -3)
    assertValid("a = float .lt 1.5", 1.25)
    assertInvalid("a = float .lt 1.5", 1.5)
    // RFC 8610 section 3.8.6: "speed = number .ge 0" covers floats too.
    assertValid("speed = number .ge 0", 0)
    assertValid("speed = number .ge 0", 0.0)
    assertValid("speed = number .ge 0", 12.5)
    assertInvalid("speed = number .ge 0", -0.5)
    assertInvalid("speed = number .ge 0", -1)
    assertValid("a = number .lt 2.5", 2)
    assertInvalid("a = number .lt 2.5", 3)
    // Compared exactly, beyond what a Double can tell apart.
    assertValid("a = uint .gt 9007199254740992.0", 9_007_199_254_740_993)
    assertInvalid("a = uint .gt 9007199254740992.0", 9_007_199_254_740_992)
    assertValid("a = number .lt 18446744073709551615", 1.8e19)
    assertInvalid("a = number .lt 18446744073709551615", 1.9e19)
    assertValid("a = number .gt -18446744073709551616", -1.8e19)
    // NaN is in no ordering relation.
    assertInvalid("a = float .ge 0.0", .float(CBORFloat(Double.nan)))
    // Only numbers are ordered.
    let errors = assertInvalid("a = any .lt 5", "x")
    XCTAssertTrue(errors.first?.message.contains("compares numbers") ?? false)
    assertInvalid("a = int .lt \"x\"", 1, kind: .schema)
    assertInvalid("a = int .lt int", 1, kind: .schema)
    assertValid("a = int .lt limit\nlimit = 10", 9)
  }

  func testEqualityControls() {
    assertValid("a = int .eq 5", 5)
    assertInvalid("a = int .eq 5", 6)
    assertValid("a = int .ne 5", 6)
    assertInvalid("a = int .ne 5", 5)
    // Top-level numbers compare by value across integer and float.
    assertValid("a = number .eq 5", 5.0)
    assertInvalid("a = number .ne 5", 5.0)
    assertValid("a = number .ne 5", 5.5)
    // Text and byte strings are equal when bytewise identical.
    assertValid("a = tstr .eq \"x\"", "x")
    assertInvalid("a = tstr .eq \"x\"", "y")
    assertValid("a = tstr .ne \"\u{e9}\"", "e\u{301}")
    assertInvalid("a = tstr .ne \"\u{e9}\"", "\u{e9}")
    assertValid("a = bstr .ne h'01'", bytes(2))
    assertInvalid("a = bstr .ne h'01'", bytes(1))
    // A text string never equals a byte string.
    assertValid("a = any .ne 'x'", "x")
    assertInvalid("a = any .eq 'x'", "x")
    // Arrays, maps, tags, and simple values.
    assertValid("a = any .eq [1, \"x\"]", [1, "x"])
    assertInvalid("a = any .eq [1, \"x\"]", [1, "y"])
    assertInvalid("a = any .ne [1, \"x\"]", [1, "x"])
    assertValid("a = any .ne [1, \"x\"]", [1, "x", 2])
    // Numbers inside containers must also agree in kind.
    assertValid("a = any .ne [1]", [1.0])
    assertValid("a = any .eq { k: 1 }", ["k": 1])
    assertValid("a = any .ne {}", ["k": 1])
    assertInvalid("a = any .ne {}", [:])
    assertValid("a = any .eq #6.1(5)", .tagged(1, 5))
    assertInvalid("a = any .eq #6.1(5)", .tagged(2, 5))
    assertValid("a = bool .ne true", false)
    assertInvalid("a = bool .ne true", true)
    assertValid("a = any .ne nil", 0)
    assertInvalid("a = any .ne nil", nil)
    // The controller must be one value.
    assertInvalid("a = int .eq int", 5, kind: .schema)
    assertInvalid("a = any .ne [* int]", [1], kind: .schema)
    assertInvalid("a = any .eq (1 / 2)", 1, kind: .schema)
  }

  func testDefault() {
    // RFC 8610 section 3.8.6.
    let cddl = """
      timer = {
        time: uint,
        ? displayed-step: (number .gt 0) .default 1
      }
      """
    assertValid(cddl, ["time": 5])
    assertValid(cddl, ["time": 5, "displayed-step": 2])
    assertValid(cddl, ["time": 5, "displayed-step": 0.5])
    // The default itself is not to be sent.
    assertInvalid(cddl, ["time": 5, "displayed-step": 1])
    assertInvalid(cddl, ["time": 5, "displayed-step": 0])
    assertValid("a = { ? flag: bool .default false }", ["flag": true])
    assertInvalid("a = { ? flag: bool .default false }", ["flag": false])
    assertInvalid("a = { ? list: [* int] .default [] }", ["list": []])
    assertValid("a = { ? list: [* int] .default [] }", ["list": [1]])
  }

  // MARK: RFC 9165

  func testPlus() {
    // RFC 9165 Figure 1.
    let cddl = """
      rect = {
        interval<X>
        interval<Y>
      }
      interval<BASE> = (
        BASE => int             ; lower bound
        (BASE .plus 1) => int   ; upper bound
        ? (BASE .plus 2) => int ; tolerance
      )
      X = 0
      Y = 3
      """
    assertValid(cddl, [0: 1, 1: 2, 3: 3, 4: 4])
    assertValid(cddl, [0: 1, 1: 2, 2: 9, 3: 3, 4: 4, 5: 9])
    assertInvalid(cddl, [0: 1, 1: 2, 3: 3])
    assertInvalid(cddl, [0: 1, 1: 2, 3: 3, 4: 4, 6: 9])
    assertValid("a = 1 .plus 2", 3)
    assertInvalid("a = 1 .plus 2", 4)
    assertValid("a = -5 .plus 2", -3)
    assertValid("a = 5 .plus -7", -2)
    assertValid("a = -2 .plus -3", -5)
    assertValid("a = 1.5 .plus 2", 3.5)
    assertValid("a = 1.5 .plus 0.25", 1.75)
    // An integer target takes the floor of the sum.
    assertValid("a = 1 .plus 2.7", 3)
    assertValid("a = 1 .plus -2.5", -2)
    assertInvalid("a = 1 .plus 2.7", 3.7)
    // As a range bound, the RFC's motivating use.
    assertValid("a = base .. (base .plus 9)\nbase = 10", 19)
    assertInvalid("a = base .. (base .plus 9)\nbase = 10", 20)
    assertInvalid("a = 18446744073709551615 .plus 1", 0, kind: .schema)
    assertInvalid("a = 1 .plus \"x\"", 1, kind: .schema)
    assertInvalid("a = int .plus 1", 1, kind: .unsupported)
  }

  func testCat() {
    // RFC 9165 Figure 2.
    let cddl = "c = \"foo\" .cat '\n  bar\n  baz\n'"
    assertValid(cddl, "foo\n  bar\n  baz\n")
    assertInvalid(cddl, "foo")
    assertInvalid(cddl, .bytes(Data("foo\n  bar\n  baz\n".utf8)))
    assertValid("a = 'ab' .cat \"cd\"", .bytes(Data("abcd".utf8)))
    assertValid("a = \"x\" .cat tail\ntail = \"y\" .cat \"z\"", "xyz")
    assertValid("a = { (\"pre-\" .cat \"fix\") => int }", ["pre-fix": 1])
    assertInvalid("a = \"x\" .cat h'ff'", "x", kind: .schema)
    assertInvalid("a = \"x\" .cat 1", "x", kind: .schema)
    assertInvalid("a = tstr .cat \"x\"", "x", kind: .unsupported)
  }

  func testDet() {
    // RFC 9165 Figures 3 and 4.
    let cddl = """
      oid = "oid" .det cbor-tags-oid
      cbor-tags-oid = '
        oid = 1*arc
        roid = *arc
        arc = [nlsb] %x00-7f
        nlsb = %x81-ff *%x80-ff
      '
      """
    assertValid(
      cddl,
      "oid\noid = 1*arc\nroid = *arc\narc = [nlsb] %x00-7f\nnlsb = %x81-ff *%x80-ff\n")
    assertInvalid(cddl, "oid")
    // Only the common indentation goes; relative indentation stays.
    assertValid("a = \"\" .det '\n    one\n      two\n  '", "\none\n  two\n")
    assertValid("a = \"  x\" .det \"  y\"", "xy")
  }

  func testFeature() {
    // RFC 9165 Figure 7: the annotation does not change what matches.
    let cddl = """
      person = {
        ? name: text
        ? organization: text
        $$person-extensions
        * (text .feature "further-person-extension") => any
      }
      $$person-extensions //= (? bloodgroup: text)
      """
    assertValid(cddl, ["name": "n", "bloodgroup": "A", "organisation": "typo"])
    assertInvalid(cddl, ["name": 5])
    assertInvalid(cddl, [5: "x"])
    assertValid("a = int .feature ([\"x\", \"detail\"])", 1)
    assertInvalid("a = int .feature \"x\"", "s")
  }

  // MARK: Unsupported operators

  func testUnsupportedOperatorsAreReportedNotIgnored() {
    for name in ["abnf", "abnfb", "pcre", "json", "anything-else"] {
      let errors = assertInvalid("a = tstr .\(name) \"x\"", "x", kind: .unsupported)
      XCTAssertEqual(errors.count, 1)
      XCTAssertTrue(
        errors.first?.message.contains("Unsupported control operator '.\(name)'") ?? false,
        "\(errors)")
    }
    // Even when the target would not match, or another alternative would.
    assertInvalid("a = tstr .abnf \"x\"", 5, kind: .unsupported)
    assertInvalid("a = (tstr .abnf \"x\") / int", 5, kind: .unsupported)
    assertInvalid("a = { ? k: tstr .abnf \"x\", * tstr => any }", ["k": "v"], kind: .unsupported)
    // A rule that is never evaluated does not get in the way.
    assertValid("a = int\nb = tstr .abnf \"x\"", 5)
  }
}
