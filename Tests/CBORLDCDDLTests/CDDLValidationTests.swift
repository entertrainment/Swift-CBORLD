import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// Matching semantics: each construct has cases that must match and cases
/// that must not.
final class CDDLValidationTests: XCTestCase {
  // MARK: Rule selection

  func testFirstRuleIsTheRoot() throws {
    let schema = try CDDLSchema("root = int\nother = tstr")
    XCTAssertTrue(schema.validate(1).isValid)
    XCTAssertFalse(schema.validate("x").isValid)
    XCTAssertTrue(schema.validate("x", rule: "other").isValid)
    XCTAssertFalse(schema.validate(1, rule: "other").isValid)
    // Prelude names can be asked for by name.
    XCTAssertTrue(schema.validate(1, rule: "uint").isValid)
  }

  func testUnusableRuleRequestsAreSchemaErrors() {
    let cddl = "root = [g]\ng = (int, tstr)\nbox<t> = [t]"
    var errors = assertInvalid(cddl, 1, rule: "missing", kind: .schema)
    XCTAssertTrue(errors.first?.message.contains("no rule named 'missing'") ?? false)
    errors = assertInvalid(cddl, 1, rule: "g", kind: .schema)
    XCTAssertTrue(errors.first?.message.contains("is a group") ?? false)
    errors = assertInvalid(cddl, 1, rule: "box", kind: .schema)
    XCTAssertTrue(errors.first?.message.contains("generic") ?? false)
    // A root that only looks like a type but names a group.
    assertInvalid("root = g\ng = (int, tstr)", 1, kind: .schema)
    // A group as the value of a member.
    assertInvalid("root = { x: g }\ng = (int, tstr)", ["x": 1], kind: .schema)
  }

  // MARK: Type choices

  func testTypeChoice() {
    let cddl = "a = int / tstr / [bool]"
    assertValid(cddl, 1)
    assertValid(cddl, "x")
    assertValid(cddl, [true])
    assertInvalid(cddl, 1.5)
    assertInvalid(cddl, [1])
  }

  // MARK: Arrays

  func testArrayIsMatchedInOrder() {
    let cddl = "a = [int, tstr, bool]"
    assertValid(cddl, [1, "x", true])
    assertInvalid(cddl, ["x", 1, true])
    assertInvalid(cddl, [1, "x"])
    assertInvalid(cddl, [1, "x", true, 4])
    assertInvalid(cddl, ["k": 1])
    assertValid("a = []", [])
    assertInvalid("a = []", [1])
  }

  func testArrayGroupChoice() {
    let cddl = "a = [int, int // tstr // bool, * bytes]"
    assertValid(cddl, [1, 2])
    assertValid(cddl, ["x"])
    assertValid(cddl, [true])
    assertValid(cddl, [true, bytes(1), bytes(2)])
    assertInvalid(cddl, [1])
    assertInvalid(cddl, [1, "x"])
    assertInvalid(cddl, [])
  }

  func testArrayMatchingBacktracks() {
    // A greedy matcher would let "* int" eat everything; here any
    // assignment that works is found.
    assertValid("a = [* int, int]", [1, 2, 3])
    assertInvalid("a = [* int, int]", [])
    assertValid("a = [* any, tstr]", [1, "a", "b"])
    assertInvalid("a = [* any, tstr]", [1, "a", 2])
    assertValid("a = [* int, ? tstr, * int]", [1, 2, "x", 3])
    assertValid("a = [? int, ? int, int]", [1])
    assertValid("a = [* (int, tstr), int]", [1, "a", 2, "b", 3])
    assertInvalid("a = [* (int, tstr), int]", [1, "a", 2, "b"])
    // First group choice fails after consuming; the second is still tried.
    assertValid("a = [(int, int // int), tstr]", [1, "x"])
    assertValid("a = [(int // int, int), tstr]", [1, 2, "x"])
  }

  func testOccurrenceOnGroups() {
    let cddl = "a = [1*2 pair]\npair = (tstr, uint)"
    assertValid(cddl, ["a", 1])
    assertValid(cddl, ["a", 1, "b", 2])
    assertInvalid(cddl, [])
    assertInvalid(cddl, ["a"])
    assertInvalid(cddl, ["a", 1, "b", 2, "c", 3])
    // A repeated group that can be empty still terminates.
    assertValid("a = [* (? int)]", [1, 2, 3])
    assertValid("a = [5* (? int)]", [])
    assertValid("a = [5*5 (? int)]", [1])
    assertInvalid("a = [5*5 (? int)]", [1, 2, 3, 4, 5, 6])
    assertInvalid("a = [* (? int)]", ["x"])
  }

  func testLowerBoundAboveUpperBoundNeverMatches() {
    // Not even when the repeated thing can be empty, or another entry could
    // take what is left over.
    assertInvalid("a = [3*2 int]", [1, 2])
    assertInvalid("a = [3*2 int]", [1, 2, 3])
    assertInvalid("a = [3*2 int]", [])
    assertInvalid("a = [3*2 (? int)]", [])
    assertInvalid("a = [3*2 (? int), * any]", [1, 2])
    assertInvalid("a = { 3*2 tstr => int }", ["a": 1, "b": 2])
    assertInvalid("a = { 3*2 tstr => int }", [:])
    assertInvalid("a = { 3*2 tstr => int, * tstr => any }", ["a": 1, "b": 2, "c": 3])
    assertInvalid("a = { 3*2 (? x: int) }", [:])
    assertInvalid("a = { 3*2 (? x: int), * tstr => any }", ["x": 1])
    assertInvalid("a = { 3*2 g }\ng = (? x: int)", [:])
    // The same shapes with satisfiable bounds do match.
    assertValid("a = [2*3 (? int)]", [])
    assertValid("a = { 2*3 (? x: int) }", [:])
    assertValid("a = { 2*3 tstr => int, * tstr => any }", ["a": 1, "b": 2, "c": "x"])
  }

  func testNestedArraysAndRecursion() {
    let cddl = "tree = [* tree] / int"
    assertValid(cddl, [1, [2, [3, []]], []])
    assertInvalid(cddl, [1, [2, ["x"]]])
  }

  // MARK: Maps

  func testStructMap() {
    let cddl = "a = { name: tstr, ? age: uint }"
    assertValid(cddl, ["name": "x"])
    assertValid(cddl, ["name": "x", "age": 3])
    assertValid(cddl, ["age": 3, "name": "x"])
    assertInvalid(cddl, ["age": 3])
    assertInvalid(cddl, ["name": "x", "age": -3])
    assertInvalid(cddl, ["name": "x", "extra": 1])
    assertInvalid(cddl, [:])
    assertInvalid(cddl, ["x"])
    assertValid("a = {}", [:])
    assertInvalid("a = {}", ["k": 1])
  }

  func testTableMap() {
    let cddl = "a = { * int => tstr }"
    assertValid(cddl, [:])
    assertValid(cddl, [1: "a", -2: "b"])
    assertInvalid(cddl, [1: "a", "x": "b"])
    assertInvalid(cddl, [1: 2])
    assertInvalid("a = { + int => tstr }", [:])
    assertValid("a = { 2*3 int => tstr }", [1: "a", 2: "b"])
    assertInvalid("a = { 2*3 int => tstr }", [1: "a"])
    assertInvalid("a = { 2*3 int => tstr }", [1: "a", 2: "b", 3: "c", 4: "d"])
  }

  func testWildcardWithStruct() {
    let cddl = "a = { id: uint, * tstr => any }"
    assertValid(cddl, ["id": 1])
    assertValid(cddl, ["id": 1, "x": [1], "y": nil])
    assertInvalid(cddl, ["x": 1])
    assertInvalid(cddl, ["id": 1, 5: 1])
  }

  func testCutLocksTheKey() {
    // RFC 8610 section 3.5.4.
    assertValid("a = { ? \"k\" => int, * tstr => any }", ["k": "nonsense"])
    assertInvalid("a = { ? \"k\" ^ => int, * tstr => any }", ["k": "nonsense"])
    assertInvalid("a = { ? \"k\": int, * tstr => any }", ["k": "nonsense"])
    assertInvalid("a = { ? k: int, * tstr => any }", ["k": "nonsense"])
    assertValid("a = { ? k: int, * tstr => any }", ["k": 1, "j": "x"])
    // A cut on a type key locks every member whose key is in the type.
    assertInvalid("a = { * uint ^ => tstr, * int => any }", [1: "x", 2: 3])
    assertValid("a = { * uint ^ => tstr, * int => any }", [1: "x", -2: 3])
    assertValid("a = { * uint => tstr, * int => any }", [1: "x", 2: 3])
    // The cut applies within the group choice being tried, not across
    // alternatives.
    assertValid("a = { k: int // k: tstr }", ["k": "x"])
  }

  func testMapGroupChoice() {
    let cddl = """
      address = { delivery }
      delivery = (
      street: tstr, ? number: uint, city //
      po-box: uint, city //
      per-pickup: true )
      city = ( name: tstr, zip-code: uint )
      """
    assertValid(cddl, ["street": "s", "name": "n", "zip-code": 1])
    assertValid(cddl, ["street": "s", "number": 4, "name": "n", "zip-code": 1])
    assertValid(cddl, ["po-box": 9, "name": "n", "zip-code": 1])
    assertValid(cddl, ["per-pickup": true])
    assertInvalid(cddl, ["per-pickup": false])
    assertInvalid(cddl, ["street": "s", "po-box": 9, "name": "n", "zip-code": 1])
    assertInvalid(cddl, ["street": "s"])
  }

  func testMapMatchingFindsAnAssignment() {
    // RFC 8610 section 3.5.3 calls this indeterminate; an assignment exists
    // for the first item and none for the second.
    let cddl = "do-not-do-this = { int => int, int => 6 }"
    assertValid(cddl, [3: 5, 4: 6])
    assertValid(cddl, [4: 6, 3: 5])
    assertInvalid(cddl, [3: 5, 4: 7])
    assertInvalid(cddl, [3: 5])
    // General before specific.
    assertValid("a = { * tstr => any, x: int }", ["x": 1, "y": 2])
    assertInvalid("a = { * tstr => any, x: int }", ["y": 2])
    assertValid("a = { * tstr => int, a: int, b: int }", ["a": 1, "b": 2, "c": 3])
    // More fitting members than an entry may take.
    assertValid("a = { tstr => int, * tstr => tstr }", ["a": "x", "b": 1, "c": "y"])
    assertInvalid("a = { tstr => int, * tstr => tstr }", ["a": 1, "b": 1])
  }

  func testOccurrenceOnGroupsInMaps() {
    let cddl = "a = { 1*2 (int => tstr, tstr => int) }"
    assertValid(cddl, [1: "a", "b": 2])
    assertValid(cddl, [1: "a", "b": 2, 3: "c", "d": 4])
    assertInvalid(cddl, [1: "a"])
    assertInvalid(cddl, [:])
    assertInvalid(cddl, [1: "a", "b": 2, 3: "c", "d": 4, 5: "e", "f": 6])
    // An occurrence on a one-entry group is the occurrence of the entry.
    assertValid("a = { * ext }\next = ( tstr => any )", ["x": 1, "y": 2])
    assertValid("a = { ext }\next = ( * tstr => any )", ["x": 1, "y": 2])
    assertValid("a = { * (? x: int) }", ["x": 1])
  }

  func testDuplicateKeysAreSeparateMembers() {
    let item = CBORItem.map([
      .init(key: "k", value: 1), .init(key: "k", value: 2),
    ])
    assertInvalid("a = { k: int }", item)
    assertValid("a = { * tstr => int }", item)
  }

  func testEntryWithoutKeyCannotMatchAMapMember() {
    let errors = assertInvalid("a = { int }", [1: 2], kind: .schema)
    XCTAssertTrue(errors.first?.message.contains("no member key") ?? false)
  }

  func testKeyTypes() {
    assertValid("a = { 1 => tstr, -1 => tstr, \"t\" => tstr }", [1: "a", -1: "b", "t": "c"])
    assertValid("a = { (1 / 2) => tstr }", [2: "a"])
    assertInvalid("a = { (1 / 2) => tstr }", [3: "a"])
    assertValid("a = { [int, int] => tstr }", [[1, 2]: "a"])
    assertValid("a = { 0..9 => tstr }", [5: "a"])
    assertInvalid("a = { 0..9 => tstr }", [10: "a"])
  }

  // MARK: Ranges

  func testIntegerRanges() {
    let cddl =
      "byte = 0..max-byte\nmax-byte = 255\nbyte1 = 0...first-non-byte\nfirst-non-byte = 256"
    for rule in ["byte", "byte1"] {
      assertValid(cddl, 0, rule: rule)
      assertValid(cddl, 255, rule: rule)
      assertInvalid(cddl, 256, rule: rule)
      assertInvalid(cddl, -1, rule: rule)
      assertInvalid(cddl, 5.0, rule: rule)
      assertInvalid(cddl, "5", rule: rule)
    }
    assertValid("a = -10..-5", -10)
    assertValid("a = -10..-5", -5)
    assertInvalid("a = -10..-5", -4)
    assertInvalid("a = -10..-5", -11)
    assertValid("a = -1..1", 0)
    assertValid("a = -18446744073709551616..18446744073709551615", .negative(.max))
    assertValid("a = -18446744073709551616..18446744073709551615", .unsigned(.max))
    // A lower bound above the upper bound is the empty set.
    assertInvalid("a = 5..1", 3)
    assertValid("a = 5..5", 5)
    assertInvalid("a = 5...5", 5)
  }

  func testFloatRanges() {
    assertValid("a = 0.0..10.0", 0.0)
    assertValid("a = 0.0..10.0", 10.0)
    assertValid("a = 0.0..10.0", float64(9.999))
    assertInvalid("a = 0.0...10.0", 10.0)
    assertInvalid("a = 0.0..10.0", 10.5)
    assertInvalid("a = 0.0..10.0", 5)
    assertInvalid("a = 0.0..10.0", .float(CBORFloat(Double.nan)))
  }

  func testRangeBoundsMustBeSingleNumbers() {
    assertInvalid("a = 0..10.0", 5, kind: .schema)
    assertInvalid("a = uint .. 5", 5, kind: .schema)
    assertInvalid("a = \"a\"..\"z\"", "m", kind: .schema)
  }

  // MARK: Tags and representation types

  func testTags() {
    let cddl = "a = #6.32(tstr)"
    assertValid(cddl, .tagged(32, "http://x"))
    assertInvalid(cddl, .tagged(33, "http://x"))
    assertInvalid(cddl, .tagged(32, 5))
    assertInvalid(cddl, "http://x")
    assertValid("a = #6(tstr)", .tagged(1, "x"))
    assertInvalid("a = #6(tstr)", .tagged(1, 1))
    assertInvalid("a = #6(tstr)", "x")
    assertValid("a = #6.5", .tagged(5, [1]))
    assertInvalid("a = #6.5", .tagged(6, [1]))
    assertValid("a = #6", .tagged(0, 0))
    assertInvalid("a = #6", 0)
    assertValid("a = #6.1(#6.2(int))", .tagged(1, .tagged(2, 3)))
    assertInvalid("a = #6.1(#6.2(int))", .tagged(2, .tagged(1, 3)))
    assertValid("a = #6.18446744073709551615(int)", .tagged(.max, 3))
  }

  func testMajorTypes() {
    let samples: [(UInt8, CBORItem)] = [
      (0, 5), (1, -5), (2, bytes(1)), (3, "t"), (4, [1]), (5, ["k": 1]),
      (6, .tagged(1, 1)), (7, true),
    ]
    for (major, _) in samples {
      for (other, item) in samples {
        if major == other {
          assertValid("a = #\(major)", item)
        } else {
          assertInvalid("a = #\(major)", item)
        }
      }
    }
    // Everything else in major type 7.
    for item: CBORItem in [false, nil, .undefined, .simple(16), .simple(200), 1.5] {
      assertValid("a = #7", item)
    }
  }

  func testMajorType7AdditionalInformation() {
    assertValid("a = #7.20", false)
    assertInvalid("a = #7.20", true)
    assertValid("a = #7.21", true)
    assertValid("a = #7.22", nil)
    assertInvalid("a = #7.22", .undefined)
    assertValid("a = #7.23", .undefined)
    assertValid("a = #7.16", .simple(16))
    assertInvalid("a = #7.16", .simple(17))
    assertInvalid("a = #7.16", 16)
    // 24 is the one-byte simple values, 32...255.
    assertValid("a = #7.24", .simple(32))
    assertValid("a = #7.24", .simple(255))
    assertInvalid("a = #7.24", .simple(16))
    assertValid("a = #7.25", float16(1.5))
    assertInvalid("a = #7.25", float32(1.5))
    assertValid("a = #7.26", float32(1.5))
    assertInvalid("a = #7.26", float64(1.5))
    assertValid("a = #7.27", float64(1.5))
    assertInvalid("a = #7.27", float16(1.5))
  }

  func testAdditionalInformationOnOtherMajorTypesIsUnsupported() {
    for major in 0...5 {
      let errors = assertInvalid("a = #\(major).5", 5, kind: .unsupported)
      XCTAssertTrue(errors.first?.message.contains("#\(major).5") ?? false)
    }
    // It is reported, not skipped, even when another alternative would
    // have matched.
    assertInvalid("a = #0.5 / int", 5, kind: .unsupported)
  }

  func testAny() {
    for item: CBORItem in [1, -1, "x", bytes(1), [1], ["k": 1], .tagged(1, 1), nil, 1.5] {
      assertValid("a = #", item)
      assertValid("a = any", item)
    }
  }

  // MARK: Generics

  func testGenerics() {
    let cddl = """
      top = pair<int, tstr> / pair<tstr, pair<int, int>>
      pair<a, b> = [a, b]
      """
    assertValid(cddl, [1, "x"])
    assertValid(cddl, ["x", [1, 2]])
    assertInvalid(cddl, ["x", 1])
    assertInvalid(cddl, [1, [1, 2]])
  }

  func testGenericArgumentsAreEvaluatedWhereTheyWereWritten() {
    // "t" inside "outer" is its own parameter; the "t" passed to "inner"
    // must not be confused with inner's parameter of the same name.
    let cddl = """
      top = outer<int>
      outer<t> = inner<[t]>
      inner<t> = { v: t }
      """
    assertValid(cddl, ["v": [1]])
    assertInvalid(cddl, ["v": 1])
    assertInvalid(cddl, ["v": ["x"]])
  }

  func testGenericGroups() {
    // RFC 8610 section 3.10: generic rules name groups as well as types.
    let cddl = """
      top = { labelled<"x", int>, labelled<"y", tstr> }
      labelled<k, v> = ( k => v )
      """
    assertValid(cddl, ["x": 1, "y": "s"])
    assertInvalid(cddl, ["x": "s", "y": 1])
    // A group passed as an argument.
    let wrap = "top = twice<pair>\ntwice<g> = [g, g]\npair = (int, tstr)"
    assertValid(wrap, [1, "a", 2, "b"])
    assertInvalid(wrap, [1, "a"])
  }

  // MARK: Unwrapping

  func testUnwrapArray() {
    // RFC 8610 section 3.7.
    let cddl = """
      advanced-header = [
        ~basic-header,
        field3: bytes,
        field4: ~time,
      ]
      basic-header = [
        field1: int,
        field2: text,
      ]
      """
    assertValid(cddl, [1, "x", bytes(1), 5])
    assertValid(cddl, [1, "x", bytes(1), 5.5])
    // Unwrapped, the basic header is not nested and the time has no tag.
    assertInvalid(cddl, [[1, "x"], bytes(1), 5])
    assertInvalid(cddl, [1, "x", bytes(1), .tagged(1, 5)])
  }

  func testUnwrapMapAndTag() {
    let cddl = """
      extended = { ~base, extra: bool }
      base = { id: uint }
      stamp = ~wrapped
      wrapped = #6.99(tstr)
      """
    assertValid(cddl, ["id": 1, "extra": true])
    assertInvalid(cddl, ["extra": true])
    assertValid(cddl, "x", rule: "stamp")
    assertInvalid(cddl, .tagged(99, "x"), rule: "stamp")
    // Through an alias, and with a choice of maps.
    assertValid("a = [~b]\nb = c\nc = [int]", [1])
    assertValid("a = { ~b }\nb = { x: int } / { y: tstr }", ["y": "s"])
    assertInvalid("a = { ~b }\nb = { x: int } / { y: tstr }", ["x": 1, "y": "s"])
  }

  func testUnwrapAndEnumerationOfGenericRules() {
    // "~" typename [genericarg] and "&" groupname [genericarg].
    let unwrapped = "a = [~pair<int, tstr>, bool]\npair<x, y> = [x, y]"
    assertValid(unwrapped, [1, "s", true])
    assertInvalid(unwrapped, [[1, "s"], true])
    assertInvalid(unwrapped, ["s", 1, true])
    let enumerated = "a = &options<1, \"two\">\noptions<x, y> = (first: x, second: y)"
    assertValid(enumerated, 1)
    assertValid(enumerated, "two")
    assertInvalid(enumerated, 2)
    // A generic parameter can itself be unwrapped or enumerated.
    assertValid("a = flat<[int, tstr]>\nflat<t> = [~t, ~t]", [1, "a", 2, "b"])
    let viaParameter = "a = oneof<pairs>\npairs = (x: 1, y: 2)\noneof<g> = &g"
    assertValid(viaParameter, 2)
    assertInvalid(viaParameter, 3)
    // A generic argument is a type1, so a bare group cannot be passed.
    assertParseError("a = oneof<(x: 1, y: 2)>\noneof<g> = &g", line: 1, column: 13)
  }

  func testUnwrapMisuseIsASchemaError() {
    assertInvalid("a = [~b]\nb = int", [1], kind: .schema)
    assertInvalid("a = ~b\nb = [int]", [1], kind: .schema)
    assertInvalid("a = [~g]\ng = (int)", [1], kind: .schema)
  }

  // MARK: Enumerations

  func testEnumeration() {
    // RFC 8610 section 2.2.2.2.
    let cddl = """
      terminal-color = &basecolors
      basecolors = (
        black: 0,  red: 1,  green: 2,  yellow: 3,
        blue: 4,  magenta: 5,  cyan: 6,  white: 7,
      )
      extended-color = &(
        basecolors,
        orange: 8,  pink: 9,  purple: 10,  brown: 11,
      )
      """
    for value in 0...7 { assertValid(cddl, CBORItem(Int64(value))) }
    assertInvalid(cddl, 8)
    assertInvalid(cddl, "red")
    for value in 0...11 { assertValid(cddl, CBORItem(Int64(value)), rule: "extended-color") }
    assertInvalid(cddl, 12, rule: "extended-color")
    // Values of any type, occurrences ignored, group choices included.
    assertValid("a = &(x: \"on\" // ? y: [int])", [3])
    assertInvalid("a = &(x: \"on\" // ? y: [int])", "off")
    assertInvalid("a = &t\nt = int", 1, kind: .schema)
  }

  // MARK: Sockets

  func testTypeSocket() {
    assertInvalid("a = $empty", 1)
    assertValid("a = $empty / tstr", "x")
    assertInvalid("a = $empty / tstr", 1)
    let plugged = "a = $ext\n$ext /= int\n$ext /= tstr"
    assertValid(plugged, 1)
    assertValid(plugged, "x")
    assertInvalid(plugged, true)
  }

  func testGroupSocket() {
    // RFC 8610 section 3.9.
    let empty = "tcp-header = {seq: uint, ack: uint, * $$tcp-option}"
    assertValid(empty, ["seq": 1, "ack": 2])
    assertInvalid(empty, ["seq": 1, "ack": 2, "sack-permitted": true])
    // An unplugged group socket that must occur can never be satisfied.
    assertInvalid("a = { $$none }", [:])
    assertInvalid("a = [ $$none ]", [])
    assertValid("a = [ * $$none ]", [])

    let plugged = """
      tcp-header = {seq: uint, ack: uint, * $$tcp-option}
      $$tcp-option //= (
      sack: [+(left: uint, right: uint)]
      )
      $$tcp-option //= (
      sack-permitted: true
      )
      """
    assertValid(plugged, ["seq": 1, "ack": 2])
    assertValid(plugged, ["seq": 1, "ack": 2, "sack-permitted": true])
    assertValid(plugged, ["seq": 1, "ack": 2, "sack": [1, 2, 3, 4], "sack-permitted": true])
    assertInvalid(plugged, ["seq": 1, "ack": 2, "sack": [1, 2, 3]])
    assertInvalid(plugged, ["seq": 1, "ack": 2, "sack": []])
    assertInvalid(plugged, ["seq": 1, "ack": 2, "sack-permitted": false])
  }

  // MARK: Group names and aliases

  func testGroupsByNameAndAlias() {
    let cddl = """
      person = { identity, employer: tstr }
      identity = pii
      pii = ( age: int, name: tstr )
      """
    assertValid(cddl, ["age": 3, "name": "n", "employer": "e"])
    assertInvalid(cddl, ["age": 3, "employer": "e"])
    assertValid("a = [(g)]\ng = (int, tstr)", [1, "x"])
    assertValid("a = [g]\ng = int", [1])
  }

  // MARK: Errors

  func testErrorsCarryPathRuleAndMessage() throws {
    let schema = try CDDLSchema(
      """
      token = { claims: [* claim], ? "a/b~c": int }
      claim = { name: tstr, value: int / tstr }
      """)
    let item: CBORItem = [
      "claims": [
        ["name": "a", "value": 1], ["name": "b", "value": "x"], ["name": "c", "value": true],
      ]
    ]
    let result = schema.validate(item)
    XCTAssertFalse(result.isValid)
    XCTAssertEqual(result.errors.count, 1)
    let error = try XCTUnwrap(result.errors.first)
    XCTAssertEqual(error.kind, .mismatch)
    XCTAssertEqual(error.path, "/claims/2/value")
    XCTAssertEqual(error.rule, "claim")
    XCTAssertEqual(error.message, "expected int / tstr, found true")
    XCTAssertEqual(
      error.description, "/claims/2/value: expected int / tstr, found true [rule claim]")

    // Text keys are escaped as in a JSON Pointer.
    let escaped = schema.validate(["claims": [], "a/b~c": "no"])
    XCTAssertEqual(escaped.errors.first?.path, "/a~1b~0c")
    XCTAssertEqual(escaped.errors.first?.rule, "token")

    // The root has the empty path.
    let root = schema.validate(5)
    XCTAssertEqual(root.errors.first?.path, "")
    XCTAssertEqual(root.errors.first?.message, "expected a map, found integer 5")
    XCTAssertEqual(
      root.errors.first?.description, "(root): expected a map, found integer 5 [rule token]")
  }

  func testErrorsNameWhatIsWrongWithContainers() throws {
    let schema = try CDDLSchema("a = { id: uint, ? tags: [* tstr], pair: [int, int] }")
    func messages(_ item: CBORItem) -> [String] {
      schema.validate(item).errors.map(\.description)
    }
    XCTAssertEqual(
      messages(["pair": [1, 2]]), ["(root): missing required member \"id\" [rule a]"])
    XCTAssertEqual(
      messages(["id": 1, "pair": [1, 2], "other": 3]),
      ["(root): unexpected member: no entry of the map allows the key other [rule a]"])
    XCTAssertEqual(
      messages(["id": 1, "pair": [1, 2], "tags": ["a", 2]]),
      ["/tags/1: expected tstr, found integer 2 [rule a]"])
    XCTAssertEqual(
      messages(["id": 1, "pair": [1]]),
      ["/pair: the array has 1 item but the group needs more; next expected: int [rule a]"])
    XCTAssertEqual(
      messages(["id": 1, "pair": [1, 2, 3]]),
      ["/pair/2: unexpected item: the array has 3 items but the group allows only 2 [rule a]"])
    XCTAssertEqual(
      messages(["id": -1, "pair": [1, 2]]), ["/id: expected uint, found integer -1 [rule a]"])
  }

  func testValidResultHasNoErrors() throws {
    let result = try CDDLSchema("a = int").validate(1)
    XCTAssertEqual(result, CDDLValidationResult(isValid: true, errors: []))
  }

  func testErrorCountIsBounded() throws {
    let schema = try CDDLSchema("a = { * tstr => int }")
    var pairs: [CBORItemPair] = []
    for index in 0..<100 { pairs.append(.init(key: .text("k\(index)"), value: "bad")) }
    var limits = CDDLValidationLimits()
    limits.maximumErrors = 5
    let result = schema.validate(.map(pairs), limits: limits)
    XCTAssertFalse(result.isValid)
    XCTAssertEqual(result.errors.count, 5)
  }

  func testSchemaIsSendableAndReusableAcrossTasks() async throws {
    let schema = try CDDLSchema("a = [* int]")
    let results = await withTaskGroup(of: Bool.self) { group in
      for index in 0..<16 {
        group.addTask {
          schema.validate(index.isMultiple(of: 2) ? [1, 2, 3] : [1, "x"]).isValid
        }
      }
      var valid = 0
      for await result in group where result { valid += 1 }
      return valid
    }
    XCTAssertEqual(results, 8)
  }
}

final class CDDLResultCodingTests: XCTestCase {
  /// Results and errors are plain values a CLI or a tool server can emit.
  func testResultsAndErrorsRoundTripThroughJSON() throws {
    let schema = try CDDLSchema("a = { id: uint }")
    let result = schema.validate(["id": "x"])
    let data = try JSONEncoder().encode(result)
    XCTAssertEqual(try JSONDecoder().decode(CDDLValidationResult.self, from: data), result)
    let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    XCTAssertEqual(object["isValid"] as? Bool, false)
    let first = try XCTUnwrap((object["errors"] as? [[String: Any]])?.first)
    XCTAssertEqual(first["kind"] as? String, "mismatch")
    XCTAssertEqual(first["path"] as? String, "/id")
    XCTAssertEqual(first["rule"] as? String, "a")

    let parseError = try XCTUnwrap(assertParseError("a = b"))
    let encoded = try JSONEncoder().encode(parseError)
    XCTAssertEqual(try JSONDecoder().decode(CDDLParseError.self, from: encoded), parseError)

    let limits = CDDLValidationLimits(maximumDepth: 7, maximumSteps: 9, maximumErrors: 3)
    let limitData = try JSONEncoder().encode(limits)
    XCTAssertEqual(try JSONDecoder().decode(CDDLValidationLimits.self, from: limitData), limits)
    XCTAssertEqual(
      Set(CDDLValidationError.Kind.allCases.map(\.rawValue)),
      ["mismatch", "resourceLimit", "unsupported", "schema"])
  }

  func testDefaultLimits() {
    let limits = CDDLValidationLimits()
    XCTAssertEqual(limits.maximumDepth, 1_024)
    XCTAssertEqual(limits.maximumSteps, 10_000_000)
    XCTAssertEqual(limits.maximumErrors, 32)
    XCTAssertEqual(limits.embeddedDecodingLimits, CBORLDDecodingLimits())
    XCTAssertEqual(CDDLValidationLimits.maximumSupportedDepth, 16_384)
  }
}
