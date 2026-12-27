import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

private final class ItemHolder: @unchecked Sendable {
  var item: CBORItem

  init(_ item: CBORItem) {
    self.item = item
  }
}

private final class SmallStackBox<T: Sendable>: @unchecked Sendable {
  let lock = NSLock()
  var value: T?
}

/// Hostile schemas and items end with a resource-limit error; they do not
/// hang, crash, or validate.
final class CDDLLimitsTests: XCTestCase {
  private func nested(_ depth: Int, innermost: CBORItem = 0, _ wrap: (CBORItem) -> CBORItem)
    -> CBORItem
  {
    var item = innermost
    for _ in 0..<depth { item = wrap(item) }
    return item
  }

  /// Releases deep nesting one level at a time. Dropping such an item whole
  /// recurses once per level, which is the test's problem and not the
  /// validator's.
  private func dismantle(_ item: inout CBORItem) {
    var done = false
    while !done {
      switch item {
      case .array(let items): item = items.first ?? 0
      case .map(let pairs): item = pairs.first?.value ?? 0
      case .tagged(_, let inner): item = inner
      default: done = true
      }
    }
  }

  private func assertResourceLimit(
    _ result: CDDLValidationResult, _ fragment: String, file: StaticString = #filePath,
    line: UInt = #line
  ) {
    XCTAssertFalse(result.isValid, file: file, line: line)
    XCTAssertEqual(result.errors.count, 1, file: file, line: line)
    XCTAssertEqual(result.errors.first?.kind, .resourceLimit, file: file, line: line)
    XCTAssertTrue(
      result.errors.first?.message.contains(fragment) ?? false,
      "\(result.errors)", file: file, line: line)
  }

  /// Runs `body` on a thread with a 512 KiB stack, the size Swift
  /// concurrency and secondary threads get on Apple platforms.
  private func onSmallStack<T: Sendable>(_ body: @escaping @Sendable () -> T) -> T? {
    let box = SmallStackBox<T>()
    let done = DispatchSemaphore(value: 0)
    let thread = Thread {
      let value = body()
      box.lock.lock()
      box.value = value
      box.lock.unlock()
      done.signal()
    }
    thread.stackSize = 512 * 1_024
    thread.start()
    done.wait()
    box.lock.lock()
    defer { box.lock.unlock() }
    return box.value
  }

  // MARK: Recursion

  func testRuleThatRecursesWithoutConsumingInput() throws {
    let started = Date()
    defer { XCTAssertLessThan(Date().timeIntervalSince(started), 120) }
    let cases: [(source: String, item: CBORItem)] = [
      ("a = a", [1]),
      ("a = b\nb = c\nc = a", [1]),
      ("a = (a)", [1]),
      ("a = a / int", [1]),
      ("a = [g]\ng = (h)\nh = (g)", [1]),
      ("a = { g }\ng = (h)\nh = (g)", ["k": 1]),
      ("a = a .within any", [1]),
      ("a = &(x: a)", [1]),
      ("a = w<a>\nw<t> = t", [1]),
      ("a = [~a]", [1]),
      ("a = { ~a }", ["k": 1]),
      ("a = int .size a", 1),
      ("a = 1 .. a", 1),
      ("a = tstr .regexp a", "x"),
    ]
    for (source, item) in cases {
      let result = try CDDLSchema(source).validate(item)
      XCTAssertFalse(result.isValid, source)
      XCTAssertEqual(result.errors.count, 1, source)
      // Never a match, and never a hang: the nesting limit or, where the
      // recursion makes the rule meaningless, an error about the schema.
      XCTAssertNotEqual(result.errors.first?.kind, .mismatch, "\(source): \(result.errors)")
    }
    for source in ["a = a", "a = [g]\ng = (h)\nh = (g)", "a = [~a]", "a = w<a>\nw<t> = t"] {
      assertResourceLimit(try CDDLSchema(source).validate([1]), "nesting limit of 1024")
    }
    for source in ["a = { g }\ng = (h)\nh = (g)", "a = { ~a }"] {
      assertResourceLimit(try CDDLSchema(source).validate(["k": 1]), "nesting limit of 1024")
    }
  }

  func testDeeplyRecursiveSchemaAgainstDeepItem() throws {
    let schema = try CDDLSchema("tree = [* tree] / int")
    var shallow = nested(100) { .array([$0]) }
    XCTAssertTrue(schema.validate(shallow).isValid)
    dismantle(&shallow)

    var limits = CDDLValidationLimits()
    limits.maximumDepth = 64
    var deep = nested(200) { .array([$0]) }
    assertResourceLimit(schema.validate(deep, limits: limits), "nesting limit of 64")
    // With room to recurse, the same item is simply valid.
    limits.maximumDepth = 2_000
    XCTAssertTrue(schema.validate(deep, limits: limits).isValid)
    dismantle(&deep)
  }

  func testDepthIsClampedToTheSupportedRange() throws {
    let schema = try CDDLSchema("a = a")
    var limits = CDDLValidationLimits()
    limits.maximumDepth = Int.max
    assertResourceLimit(
      schema.validate(1, limits: limits),
      "nesting limit of \(CDDLValidationLimits.maximumSupportedDepth)")
    for depth in [0, -5] {
      limits.maximumDepth = depth
      assertResourceLimit(schema.validate(1, limits: limits), "nesting limit of 1")
    }
  }

  /// Every way the matcher recurses, driven to the largest depth it
  /// supports, from a thread with a small stack.
  func testMaximumDepthDoesNotOverflowTheStack() throws {
    let shapes: [(String, @Sendable (CBORItem) -> CBORItem)] = [
      ("a = [a] / 1", { .array([$0]) }),
      ("a = [* a] / 1", { .array([$0]) }),
      ("a = { x: a } / 1", { .map([.init(key: "x", value: $0)]) }),
      ("a = { * tstr => a } / 1", { .map([.init(key: "x", value: $0)]) }),
      (
        "a = { g } / 1\ng = (? y: int, (x: a // z: int))",
        { .map([.init(key: "x", value: $0)]) }
      ),
      ("a = #6.1(a) / 1", { .tagged(1, $0) }),
      ("a = w<a> / 1\nw<t> = [t]", { .array([$0]) }),
      ("a = [~b] / 1\nb = [a]", { .array([$0]) }),
      ("a = ([a] .within any) / 1", { .array([$0]) }),
      ("a = ([a] .feature \"f\") / 1", { .array([$0]) }),
      ("a = &(x: [a]) / 1", { .array([$0]) }),
    ]
    let limits = CDDLValidationLimits(maximumDepth: CDDLValidationLimits.maximumSupportedDepth)
    for (source, wrap) in shapes {
      let schema = try CDDLSchema(source)
      // One owner only, so the nesting can be taken apart level by level.
      let holder = ItemHolder(nested(20_000, wrap))
      let result = onSmallStack { schema.validate(holder.item, limits: limits) }
      assertResourceLimit(
        try XCTUnwrap(result), "nesting limit of \(CDDLValidationLimits.maximumSupportedDepth)")
      dismantle(&holder.item)
    }
  }

  func testCombinationSearchIsBoundedInDepth() throws {
    // More fitting members than the entry may take, and no selection works.
    let schema = try CDDLSchema("a = { 5000*5000 tstr => int, never: bool }")
    var pairs: [CBORItemPair] = []
    for index in 0..<6_000 { pairs.append(.init(key: .text("k\(index)"), value: 1)) }
    let result = schema.validate(.map(pairs))
    XCTAssertFalse(result.isValid)
    XCTAssertEqual(result.errors.first?.kind, .resourceLimit)
  }

  // MARK: Backtracking

  func testExponentialTypeChoiceBacktracking() throws {
    // Every level tries the same failing subtree three times: 3^40 paths.
    let schema = try CDDLSchema("x = [x] / [x] / [x] / 1")
    var limits = CDDLValidationLimits()
    limits.maximumSteps = 200_000
    var item = nested(40, innermost: 2) { .array([$0]) }
    let started = Date()
    assertResourceLimit(schema.validate(item, limits: limits), "limit of 200000 matching steps")
    XCTAssertLessThan(Date().timeIntervalSince(started), 120)
    // The same shape that does match needs no backtracking at all.
    dismantle(&item)
    var matching = nested(40, innermost: 1) { .array([$0]) }
    XCTAssertTrue(schema.validate(matching, limits: limits).isValid)
    dismantle(&matching)
  }

  func testExponentialMapBacktracking() throws {
    // Two overlapping wildcards and a required member that is absent: every
    // split of the members between the wildcards is a candidate.
    let schema = try CDDLSchema("a = { * tstr => any, * tstr => any, x: bool }")
    var pairs: [CBORItemPair] = []
    for index in 0..<40 { pairs.append(.init(key: .text("k\(index)"), value: 1)) }
    var limits = CDDLValidationLimits()
    limits.maximumSteps = 100_000
    let started = Date()
    assertResourceLimit(
      schema.validate(.map(pairs), limits: limits), "limit of 100000 matching steps")
    XCTAssertLessThan(Date().timeIntervalSince(started), 120)
    // With the member present the first assignment tried succeeds.
    pairs.append(.init(key: "x", value: true))
    XCTAssertTrue(schema.validate(.map(pairs), limits: limits).isValid)
  }

  func testOrdinaryMismatchesDoNotBacktrackExponentially() throws {
    // A struct with a wildcard and one member nothing allows: the verdict
    // is a plain mismatch, well inside a small step budget.
    let schema = try CDDLSchema("a = { id: uint, ? name: tstr, * tstr => int }")
    var pairs: [CBORItemPair] = [.init(key: "id", value: 1)]
    for index in 0..<200 { pairs.append(.init(key: .text("k\(index)"), value: 1)) }
    pairs.append(.init(key: 99, value: 1))
    var limits = CDDLValidationLimits()
    limits.maximumSteps = 20_000
    let result = schema.validate(.map(pairs), limits: limits)
    XCTAssertFalse(result.isValid)
    XCTAssertEqual(
      result.errors.map(\.description),
      ["(root): unexpected member: no entry of the map allows the key 99 [rule a]"])
  }

  // MARK: Steps

  /// `.regexp` has no time bound, so a caller can turn it off; the result
  /// is then "no verdict", never valid and never a mismatch.
  func testRegularExpressionsCanBeTurnedOff() throws {
    let schema = try CDDLSchema(#"word = tstr .regexp "[a-z]+""#)
    XCTAssertTrue(schema.validate(.text("abc")).isValid)
    let mismatch = schema.validate(.text("ABC"))
    XCTAssertFalse(mismatch.isValid)
    XCTAssertTrue(mismatch.isConclusive)

    let off = CDDLValidationLimits(allowsRegularExpressions: false)
    for text in ["abc", "ABC"] {
      let result = schema.validate(.text(text), limits: off)
      XCTAssertFalse(result.isValid)
      XCTAssertFalse(result.isConclusive)
      XCTAssertEqual(result.errors.map(\.kind), [.unsupported])
    }
    // The target type is still checked first, so a plain mismatch stays one.
    let integer = schema.validate(.unsigned(1), limits: off)
    XCTAssertTrue(integer.isConclusive)
    XCTAssertTrue(schema.hasRule(named: "word"))
    XCTAssertTrue(schema.hasRule(named: "uint"))
    XCTAssertFalse(schema.hasRule(named: "nobody"))
  }

  func testStepLimit() throws {
    let schema = try CDDLSchema("a = [* int]")
    let item = CBORItem.array(Array(repeating: 1, count: 10_000))
    var limits = CDDLValidationLimits()
    limits.maximumSteps = 1_000
    assertResourceLimit(schema.validate(item, limits: limits), "limit of 1000 matching steps")
    limits.maximumSteps = 0
    assertResourceLimit(schema.validate(item, limits: limits), "limit of 0 matching steps")
    limits.maximumSteps = -1
    assertResourceLimit(schema.validate(1, limits: limits), "matching steps")
  }

  func testLargeFlatContainersFitTheDefaultLimits() throws {
    let array = CBORItem.array((0..<100_000).map { CBORItem.unsigned(UInt64($0)) })
    XCTAssertTrue(try CDDLSchema("a = [* uint]").validate(array).isValid)
    XCTAssertFalse(try CDDLSchema("a = [* nint]").validate(array).isValid)
    XCTAssertTrue(try CDDLSchema("a = [* uint, uint]").validate(array).isValid)

    var pairs: [CBORItemPair] = []
    for index in 0..<20_000 { pairs.append(.init(key: .unsigned(UInt64(index)), value: "v")) }
    XCTAssertTrue(try CDDLSchema("a = { * uint => tstr }").validate(.map(pairs)).isValid)
    XCTAssertTrue(try CDDLSchema("a = { * e }\ne = ( uint => tstr )").validate(.map(pairs)).isValid)
    let result = try CDDLSchema("a = { * uint => bstr }").validate(.map(pairs))
    XCTAssertFalse(result.isValid)
    XCTAssertEqual(result.errors.first?.kind, .mismatch)
  }

  func testHugeOccurrenceBoundsTerminate() throws {
    XCTAssertFalse(try CDDLSchema("a = [1000000000*2000000000 int]").validate([1, 2]).isValid)
    XCTAssertTrue(
      try CDDLSchema("a = [18446744073709551615* (? int)]").validate([1, 2]).isValid)
    XCTAssertTrue(try CDDLSchema("a = [* (* (* int))]").validate([1, 2, 3]).isValid)
    XCTAssertTrue(
      try CDDLSchema("a = { 4000000000* (? x: int) }").validate(["x": 1]).isValid)
    XCTAssertEqual(
      try CDDLSchema("a = [1000000000*2000000000 int]").validate([1, 2]).errors.first?.kind,
      .mismatch)
  }

  func testBitsOverALargeByteStringIsCounted() throws {
    let schema = try CDDLSchema("a = bstr .bits (0..7)")
    var limits = CDDLValidationLimits()
    limits.maximumSteps = 10_000
    let item = CBORItem.bytes(Data(repeating: 0xff, count: 100_000))
    let result = schema.validate(item, limits: limits)
    XCTAssertFalse(result.isValid)
    // Bit 8 is rejected long before the budget matters.
    XCTAssertEqual(result.errors.first?.kind, .mismatch)
    let open = try CDDLSchema("a = bstr .bits uint")
    assertResourceLimit(open.validate(item, limits: limits), "matching steps")
  }

  // MARK: Parser

  func testHostileNestingIsAParseError() {
    for (open, close) in [("[", "]"), ("{ x: ", " }"), ("(", ")"), ("#6.1(", ")"), ("[(", ")]")] {
      let source =
        "a = " + String(repeating: open, count: 20_000) + "int"
        + String(repeating: close, count: 20_000)
      let error = onSmallStack { () -> CDDLParseError? in
        do {
          _ = try CDDLSchema(source)
          return nil
        } catch {
          return error as? CDDLParseError
        }
      }
      XCTAssertEqual(error??.line, 1)
      XCTAssertTrue(
        error??.message.contains("nesting exceeds") ?? false, "\(String(describing: error))")
    }
    assertParseError("a = b" + String(repeating: "<b", count: 20_000), contains: "nesting exceeds")
  }

  func testReasonableNestingParses() {
    let depth = 40
    let source =
      "a = " + String(repeating: "[", count: depth) + "int" + String(repeating: "]", count: depth)
    let item = nested(depth) { .array([$0]) }
    assertValid(source, item)
    let parenthesized =
      "a = " + String(repeating: "(", count: 100) + "int" + String(repeating: ")", count: 100)
    assertValid(parenthesized, 1)
  }

  func testLongFlatSchemasParseInLinearTime() throws {
    // Thousands of rules and a long choice: neither nests.
    var source =
      "root = [* entry]\nentry = " + (0..<5_000).map { "e\($0)" }.joined(separator: " / ")
    for index in 0..<5_000 { source += "\ne\(index) = \(index)" }
    let started = Date()
    let schema = try CDDLSchema(source)
    XCTAssertEqual(schema.ruleNames.count, 5_002)
    XCTAssertTrue(schema.validate([0, 4_999, 17]).isValid)
    XCTAssertFalse(schema.validate([5_000]).isValid)
    XCTAssertLessThan(Date().timeIntervalSince(started), 120)
  }
}
