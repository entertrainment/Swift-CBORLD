import CBORLD
import Foundation

/// The generic arguments in force inside one use of a generic rule. An
/// argument is evaluated in the environment of the place that supplied it.
final class Environment: Sendable {
  struct Binding: Sendable {
    let type: Type1Expression
    let environment: Environment?
  }

  let bindings: [String: Binding]

  init(_ bindings: [String: Binding]) {
    self.bindings = bindings
  }
}

/// The members of a map that no group entry has consumed yet.
struct MemberSet: Hashable {
  private var words: [UInt64]
  private(set) var count: Int

  /// All of `0..<count`.
  init(full count: Int) {
    self.count = count
    words = Array(repeating: UInt64.max, count: (count + 63) / 64)
  }

  var isEmpty: Bool { count == 0 }

  func contains(_ member: Int) -> Bool {
    words[member >> 6] & (1 << UInt64(member & 63)) != 0
  }

  mutating func remove(_ member: Int) {
    let bit: UInt64 = 1 << UInt64(member & 63)
    guard words[member >> 6] & bit != 0 else { return }
    words[member >> 6] &= ~bit
    count -= 1
  }
}

/// The errors worth reporting: those recorded deepest in the item, which is
/// where a mismatch is most specific.
struct FailureLog {
  struct Mark {
    var bestDepth: Int
    var count: Int
  }

  var bestDepth = -1
  var entries: [CDDLValidationError] = []
  var limit: Int

  var mark: Mark { Mark(bestDepth: bestDepth, count: entries.count) }

  mutating func record(depth: Int, _ error: CDDLValidationError) {
    if depth > bestDepth {
      bestDepth = depth
      entries = [error]
    } else if depth == bestDepth, entries.count < limit, !entries.contains(error) {
      entries.append(error)
    }
  }

  /// Replaces what was recorded at `depth` since `mark` with `error`, unless
  /// something deeper is on record.
  mutating func collapse(since mark: Mark, depth: Int, _ error: CDDLValidationError) {
    guard bestDepth <= depth else { return }
    if bestDepth == depth, mark.bestDepth == depth {
      entries.removeSubrange(min(mark.count, entries.count)...)
    } else {
      entries.removeAll()
    }
    bestDepth = depth
    if entries.count < limit, !entries.contains(error) { entries.append(error) }
  }
}

/// Matches one item against a rule.
///
/// The matcher runs twice at most: once with recording off to get the
/// verdict, and, only when the item does not match, once more to collect
/// errors. Probes that are expected to fail often, such as trying a map key
/// against every entry, stay quiet in both passes; containers explain their
/// own failures afterwards from what was tried.
final class Matcher {
  /// Ends validation without a verdict.
  enum Abort: Error {
    case resourceLimit(String)
    case unsupported(String)
    case schema(String)
  }

  private enum PathComponent {
    case index(Int)
    case key(CBORItem)
    case embedded
  }

  private let rules: [String: Rule]
  private let limits: CDDLValidationLimits
  private let maximumDepth: Int
  private var steps = 0
  private var depth = 0
  /// Recording is off while this is above zero.
  private var quiet: Int
  private var path: [PathComponent] = []
  private var ruleStack: [String] = []
  private var log: FailureLog
  private var expressions: [String: NSRegularExpression] = [:]

  private init(rules: [String: Rule], limits: CDDLValidationLimits, recording: Bool) {
    self.rules = rules
    self.limits = limits
    maximumDepth = Self.effectiveDepth(limits)
    quiet = recording ? 0 : 1
    log = FailureLog(limit: max(1, limits.maximumErrors))
  }

  static func effectiveDepth(_ limits: CDDLValidationLimits) -> Int {
    min(max(limits.maximumDepth, 1), CDDLValidationLimits.maximumSupportedDepth)
  }

  // MARK: - Entry point

  static func validate(
    _ item: CBORItem,
    rule name: String,
    rules: [String: Rule],
    limits: CDDLValidationLimits
  ) -> CDDLValidationResult {
    func failed(_ kind: CDDLValidationError.Kind, _ message: String) -> CDDLValidationResult {
      .init(
        isValid: false,
        errors: [.init(kind: kind, path: "", rule: name, message: message)])
    }
    guard let rule = rules[name] else {
      return failed(.schema, "The schema has no rule named '\(name)'.")
    }
    guard rule.parameters.isEmpty else {
      return failed(
        .schema, "Rule '\(name)' is generic; an item can only be validated against a concrete type."
      )
    }
    guard case .type(let type) = rule.body else {
      return failed(
        .schema,
        "Rule '\(name)' is a group; only a type can be validated (RFC 8610 section 2.2.4).")
    }

    func run(recording: Bool) -> (Result<Bool, Abort>, [CDDLValidationError]) {
      let matcher = Matcher(rules: rules, limits: limits, recording: recording)
      if !rule.isPrelude { matcher.ruleStack.append(name) }
      do {
        return (.success(try matcher.matches(type, item, nil)), matcher.log.entries)
      } catch let abort as Abort {
        return (.failure(abort), matcher.log.entries)
      } catch {
        return (.failure(.schema("\(error)")), matcher.log.entries)
      }
    }

    func aborted(_ abort: Abort) -> CDDLValidationResult {
      switch abort {
      case .resourceLimit(let message): failed(.resourceLimit, message)
      case .unsupported(let message): failed(.unsupported, message)
      case .schema(let message): failed(.schema, message)
      }
    }

    switch run(recording: false).0 {
    case .success(true):
      return .init(isValid: true, errors: [])
    case .failure(let abort):
      return aborted(abort)
    case .success(false):
      break
    }
    // The item does not match. Explaining why costs extra matching, which
    // may run into a limit the verdict itself stayed under; the verdict
    // stands either way.
    let (_, errors) = run(recording: true)
    if errors.isEmpty {
      return failed(.mismatch, "The item does not match rule '\(name)'.")
    }
    return .init(isValid: false, errors: errors)
  }

  // MARK: - Bookkeeping

  private func step() throws {
    steps += 1
    guard steps <= limits.maximumSteps else {
      throw Abort.resourceLimit(
        "Validation stopped after the limit of \(limits.maximumSteps) matching steps; the schema may backtrack excessively on this item."
      )
    }
  }

  /// Counts `units` steps at once, for work that scans a container.
  private func charge(_ units: Int) throws {
    steps += max(units, 0) - 1
    try step()
  }

  /// Counts a step and a level of nesting. Pair with `defer { depth -= 1 }`.
  private func enter() throws {
    try step()
    depth += 1
    guard depth <= maximumDepth else {
      throw Abort.resourceLimit(
        "Validation stopped at the nesting limit of \(maximumDepth); the schema may recurse without consuming the item."
      )
    }
  }

  private var renderedPath: String {
    var result = ""
    for component in path {
      result += "/"
      switch component {
      case .index(let index): result += String(index)
      case .key(let key): result += Diagnostics.keyComponent(key)
      case .embedded: result += "(cbor)"
      }
    }
    return result
  }

  private func error(_ message: String) -> CDDLValidationError {
    .init(kind: .mismatch, path: renderedPath, rule: ruleStack.last, message: message)
  }

  private func fail(_ message: @autoclosure () -> String) {
    guard quiet == 0 else { return }
    log.record(depth: path.count, error(message()))
  }

  private func collapse(_ mark: FailureLog.Mark, _ message: @autoclosure () -> String) {
    guard quiet == 0 else { return }
    log.collapse(since: mark, depth: path.count, error(message()))
  }

  private func quietly<T>(_ body: () throws -> T) rethrows -> T {
    quiet += 1
    defer { quiet -= 1 }
    return try body()
  }

  private func expected(_ what: String, _ item: CBORItem) -> String {
    "expected \(Diagnostics.shortened(what)), found \(Diagnostics.describe(item))"
  }

  // MARK: - Types

  private func matches(_ type: TypeExpression, _ item: CBORItem, _ env: Environment?) throws
    -> Bool
  {
    if type.choices.count == 1, let only = type.choices.first {
      return try matches(only, item, env)
    }
    let mark = log.mark
    let snapshot = quiet == 0 ? log : nil
    for choice in type.choices {
      if try matches(choice, item, env) {
        // Whatever the earlier alternatives complained about is moot.
        if let snapshot { log = snapshot }
        return true
      }
    }
    collapse(mark, expected(type.description, item))
    return false
  }

  private func matches(_ type: Type1Expression, _ item: CBORItem, _ env: Environment?) throws
    -> Bool
  {
    try enter()
    defer { depth -= 1 }
    guard let operation = type.operation else {
      return try matches(type.target, item, env)
    }
    switch operation.kind {
    case .range(let inclusive):
      return try matchesRange(type, operation.controller, inclusive, item, env)
    case .control(let name):
      return try matchesControl(name, type, operation.controller, item, env)
    }
  }

  private func matches(_ type: Type2Expression, _ item: CBORItem, _ env: Environment?) throws
    -> Bool
  {
    switch type {
    case .value(let literal):
      if Self.literal(literal, equals: item) { return true }
      fail(expected(literal.description, item))
      return false

    case .name(let name, let arguments):
      return try matchesName(name, arguments, item, env)

    case .parenthesized(let inner):
      return try matches(inner, item, env)

    case .map(let group):
      guard case .map(let pairs) = item else {
        fail(expected("a map", item))
        return false
      }
      return try matchesMap(group, pairs, env)

    case .array(let group):
      guard case .array(let items) = item else {
        fail(expected("an array", item))
        return false
      }
      return try matchesArray(group, items, env)

    case .unwrap(let name, let arguments):
      switch try unwrap(name, arguments, env) {
      case .type(let inner, let innerEnv):
        return try matches(inner, item, innerEnv)
      case .group:
        throw Abort.schema(
          "'~\(name)' unwraps to a group, which can only be used inside an array or a map.")
      }

    case .enumeration(let group):
      if try matchesEnumeration(group, item, env) { return true }
      fail(expected("one of the values of \(type)", item))
      return false

    case .enumerationName(let name, let arguments):
      let reference = TypeExpression(choices: [
        Type1Expression(
          target: .name(name, arguments), operation: nil, position: .init(offset: 0))
      ])
      guard let (group, groupEnv) = try groupView(reference, env) else {
        throw Abort.schema("'&\(name)' needs a group, but '\(name)' is a type.")
      }
      if try matchesEnumeration(group, item, groupEnv) { return true }
      fail(expected("one of the values of \(type)", item))
      return false

    case .tag(let number, let content):
      guard case .tagged(let tag, let inner) = item, number == nil || number == tag else {
        fail(expected(number.map { "tag \($0)" } ?? "a tagged item", item))
        return false
      }
      return try matches(content, inner, env)

    case .major(let major, let information):
      let matched = try Self.item(item, hasMajor: major, information: information)
      if !matched { fail(expected(type.description, item)) }
      return matched

    case .any:
      return true
    }
  }

  private static func literal(_ literal: Literal, equals item: CBORItem) -> Bool {
    switch (literal, item) {
    case (.integer(let value), .unsigned), (.integer(let value), .negative):
      IntegerValue(item) == value
    case (.float(let value), .float(let float)):
      float.value == value
    case (.text(let value), .text(let text)):
      value.utf8.elementsEqual(text.utf8)
    case (.bytes(let value), .bytes(let data)):
      value == data
    default:
      false
    }
  }

  private static func item(_ item: CBORItem, hasMajor major: UInt8, information: UInt64?) throws
    -> Bool
  {
    guard let information else { return item.majorType == major }
    switch major {
    case 6:
      if case .tagged(information, _) = item { return true }
      return false
    case 7:
      switch (information, item) {
      case (0...19, .simple(let value)): return UInt64(value) == information
      case (20, .bool(false)), (21, .bool(true)), (22, .null), (23, .undefined): return true
      case (24, .simple(let value)): return value >= 32
      case (25, .float(let float)): return float.width == .half
      case (26, .float(let float)): return float.width == .single
      case (27, .float(let float)): return float.width == .double
      default: return false
      }
    default:
      throw Abort.unsupported(
        "'#\(major).\(information)' constrains the additional information of major type \(major), which this validator does not support."
      )
    }
  }

  private func matchesName(
    _ name: String, _ arguments: [Type1Expression], _ item: CBORItem, _ env: Environment?
  ) throws -> Bool {
    if let binding = env?.bindings[name] {
      return try matches(binding.type, item, binding.environment)
    }
    guard let rule = rules[name] else {
      if name.hasPrefix("$") {
        fail("the socket '\(name)' has no plug, so nothing matches it")
        return false
      }
      throw Abort.schema("Undefined name '\(name)'.")
    }
    guard case .type(let type) = rule.body else {
      throw Abort.schema("'\(name)' is a group and cannot be used where a type is expected.")
    }
    let inner = try bind(rule, arguments, env)
    if rule.isPrelude {
      let mark = log.mark
      if try matches(type, item, inner) { return true }
      collapse(mark, expected(name, item))
      return false
    }
    ruleStack.append(name)
    defer { ruleStack.removeLast() }
    return try matches(type, item, inner)
  }

  private func bind(_ rule: Rule, _ arguments: [Type1Expression], _ env: Environment?) throws
    -> Environment?
  {
    guard rule.parameters.count == arguments.count else {
      throw Abort.schema(
        "Rule '\(rule.name)' takes \(rule.parameters.count) generic argument(s) but \(arguments.count) are given."
      )
    }
    guard !rule.parameters.isEmpty else { return nil }
    var bindings: [String: Environment.Binding] = [:]
    for (parameter, argument) in zip(rule.parameters, arguments) {
      bindings[parameter] = .init(type: argument, environment: env)
    }
    return Environment(bindings)
  }

  // MARK: - Single values

  /// The one value `type` stands for, when it is a literal, a name or
  /// parenthesis around one, or a literal computed by `.plus`, `.cat`, or
  /// `.det`. `nil` when it is anything else.
  private func literalValue(_ type: Type2Expression, _ env: Environment?) throws -> Literal? {
    switch type {
    case .value(let literal):
      return literal
    case .parenthesized(let inner):
      guard inner.choices.count == 1, let only = inner.choices.first else { return nil }
      return try literalValue(only, env)
    case .name(let name, let arguments):
      if let binding = env?.bindings[name] {
        return try literalValue(binding.type, binding.environment)
      }
      guard let rule = rules[name], case .type(let inner) = rule.body,
        inner.choices.count == 1, let only = inner.choices.first
      else { return nil }
      return try literalValue(only, try bind(rule, arguments, env))
    default:
      return nil
    }
  }

  private func literalValue(_ type: Type1Expression, _ env: Environment?) throws -> Literal? {
    try enter()
    defer { depth -= 1 }
    guard let operation = type.operation else {
      return try literalValue(type.target, env)
    }
    guard case .control(let name) = operation.kind, ["plus", "cat", "det"].contains(name) else {
      return nil
    }
    guard let left = try literalValue(type.target, env),
      let right = try literalValue(operation.controller, env)
    else { return nil }
    return try Self.compute(name, left, right)
  }

  /// RFC 9165 section 2.
  private static func compute(_ name: String, _ left: Literal, _ right: Literal) throws -> Literal {
    if name == "plus" {
      switch (left, right) {
      case (.integer(let target), .integer(let controller)):
        guard let sum = target.adding(controller) else {
          throw Abort.schema("The sum computed by '.plus' leaves the CBOR integer range.")
        }
        return .integer(sum)
      case (.float(let target), .float(let controller)):
        return .float(target + controller)
      case (.float(let target), .integer(let controller)):
        return .float(target + controller.doubleValue)
      case (.integer(let target), .float(let controller)):
        // The sum takes the type of the target; a float becomes its floor.
        guard let sum = IntegerValue(flooring: target.doubleValue + controller) else {
          throw Abort.schema("The sum computed by '.plus' leaves the CBOR integer range.")
        }
        return .integer(sum)
      default:
        throw Abort.schema("'.plus' needs a numeric target and a numeric controller.")
      }
    }
    func content(_ literal: Literal) throws -> [UInt8] {
      switch literal {
      case .text(let text): return Array(text.utf8)
      case .bytes(let data): return Array(data)
      default:
        throw Abort.schema("'.\(name)' needs a string target and a string controller.")
      }
    }
    var first = try content(left)
    var second = try content(right)
    if name == "det" {
      first = dedent(first)
      second = dedent(second)
    }
    let joined = first + second
    if case .bytes = left { return .bytes(Data(joined)) }
    guard let text = String(validatingUTF8Bytes: joined) else {
      throw Abort.schema("The text computed by '.\(name)' is not valid UTF-8.")
    }
    return .text(text)
  }

  /// RFC 9165 section 2.3: removes the smallest indentation found on a
  /// non-blank line from every line.
  private static func dedent(_ bytes: [UInt8]) -> [UInt8] {
    let lines = bytes.split(separator: 0x0a, omittingEmptySubsequences: false)
    func indentation(_ line: ArraySlice<UInt8>) -> Int {
      line.prefix { $0 == 0x20 }.count
    }
    let smallest =
      lines
      .filter { line in line.contains { $0 != 0x20 } }
      .map(indentation)
      .min() ?? 0
    var result: [UInt8] = []
    for (number, line) in lines.enumerated() {
      if number > 0 { result.append(0x0a) }
      result.append(contentsOf: line.dropFirst(min(smallest, indentation(line))))
    }
    return result
  }

  /// Whether `type` denotes exactly one value, as the controller of `.eq`,
  /// `.ne`, and `.default` must.
  private func isSingleValue(_ type: Type2Expression, _ env: Environment?) throws -> Bool {
    try enter()
    defer { depth -= 1 }
    switch type {
    case .value:
      return true
    case .major(7, let information?):
      return information <= 23
    case .parenthesized(let inner):
      return try isSingleValue(inner, env)
    case .name(let name, let arguments):
      if let binding = env?.bindings[name] {
        return try isSingleValue(.init(choices: [binding.type]), binding.environment)
      }
      guard let rule = rules[name], case .type(let inner) = rule.body else { return false }
      return try isSingleValue(inner, try bind(rule, arguments, env))
    case .tag(let number, let content):
      return try number != nil && isSingleValue(content, env)
    case .array(let group), .map(let group):
      return try isSingleValue(group, env)
    default:
      return false
    }
  }

  private func isSingleValue(_ type: TypeExpression, _ env: Environment?) throws -> Bool {
    guard type.choices.count == 1, let only = type.choices.first else { return false }
    if only.operation != nil { return try literalValue(only, env) != nil }
    return try isSingleValue(only.target, env)
  }

  private func isSingleValue(_ group: GroupExpression, _ env: Environment?) throws -> Bool {
    guard group.choices.count == 1, let choice = group.choices.first else { return false }
    for entry in choice.entries {
      if let occurrence = entry.occurrence, occurrence.minimum != 1 || occurrence.maximum != 1 {
        return false
      }
      switch try shape(of: entry, env) {
      case .value(let key, let type, let valueEnv):
        if let key, try !isSingleValue(.init(choices: [key.type]), valueEnv) { return false }
        if try !isSingleValue(type, valueEnv) { return false }
      case .group(let inner, let innerEnv):
        if try !isSingleValue(inner, innerEnv) { return false }
      }
    }
    return true
  }

  // MARK: - Ranges and controls

  private func matchesRange(
    _ type: Type1Expression, _ upper: Type2Expression, _ inclusive: Bool, _ item: CBORItem,
    _ env: Environment?
  ) throws -> Bool {
    guard let low = try literalValue(type.target, env), let high = try literalValue(upper, env)
    else {
      throw Abort.schema(
        "Both ends of the range '\(type)' must be a single integer or floating-point value.")
    }
    let matched: Bool
    switch (low, high) {
    case (.integer(let low), .integer(let high)):
      guard let value = IntegerValue(item) else {
        fail(expected("an integer in \(type)", item))
        return false
      }
      matched = low <= value && (inclusive ? value <= high : value < high)
    case (.float(let low), .float(let high)):
      guard case .float(let float) = item else {
        fail(expected("a floating-point number in \(type)", item))
        return false
      }
      matched = low <= float.value && (inclusive ? float.value <= high : float.value < high)
    case (.integer, .float), (.float, .integer):
      throw Abort.schema(
        "The range '\(type)' mixes an integer and a floating-point bound, which RFC 8610 section 2.2.2.1 leaves undefined."
      )
    default:
      throw Abort.schema("The range '\(type)' needs numeric bounds.")
    }
    if !matched { fail(expected("a value in \(type)", item)) }
    return matched
  }

  /// -1, 0, or 1 as `item` is below, equal to, or above `literal`; `nil`
  /// when either is not a number or a NaN is involved.
  private static func order(_ item: CBORItem, _ literal: Literal) -> Int? {
    switch (item, literal) {
    case (.unsigned, .integer(let right)), (.negative, .integer(let right)):
      guard let left = IntegerValue(item) else { return nil }
      return left < right ? -1 : (left > right ? 1 : 0)
    case (.float(let float), .float(let right)):
      let left = float.value
      if left.isNaN || right.isNaN { return nil }
      return left < right ? -1 : (left > right ? 1 : 0)
    case (.unsigned, .float(let right)), (.negative, .float(let right)):
      return IntegerValue(item)?.compared(to: right)
    case (.float(let float), .integer(let right)):
      return right.compared(to: float.value).map { -$0 }
    default:
      return nil
    }
  }

  private func matchesControl(
    _ name: String, _ type: Type1Expression, _ controller: Type2Expression, _ item: CBORItem,
    _ env: Environment?
  ) throws -> Bool {
    let target = type.target
    switch name {
    case "plus", "cat", "det":
      guard let literal = try literalValue(type, env) else {
        throw Abort.unsupported(
          "'.\(name)' is supported only between two single values; '\(type)' has a target or controller that is not one."
        )
      }
      if Self.literal(literal, equals: item) { return true }
      fail(expected(literal.description, item))
      return false

    case "feature":
      // RFC 9165 section 4: an annotation. The target decides.
      return try matches(target, item, env)

    case "and", "within":
      guard try matches(target, item, env) else { return false }
      return try matches(controller, item, env)

    case "size":
      guard try matches(target, item, env) else { return false }
      return try matchesSize(type, controller, item, env)

    case "bits":
      guard try matches(target, item, env) else { return false }
      return try matchesBits(type, controller, item, env)

    case "regexp":
      guard try matches(target, item, env) else { return false }
      guard case .text(let pattern)? = try literalValue(controller, env) else {
        throw Abort.schema("The controller of '.regexp' must be a text string.")
      }
      guard case .text(let text) = item else {
        fail(expected("text matching \(Diagnostics.quoted(pattern))", item))
        return false
      }
      guard limits.allowsRegularExpressions else {
        throw Abort.unsupported("'.regexp' is turned off by the validation limits.")
      }
      let expression = try regularExpression(pattern)
      let range = NSRange(text.startIndex..<text.endIndex, in: text)
      if expression.firstMatch(in: text, options: [], range: range) != nil { return true }
      fail(
        "\(Diagnostics.describe(item)) does not match the regular expression \(Diagnostics.quoted(pattern))"
      )
      return false

    case "cbor", "cborseq":
      guard try matches(target, item, env) else { return false }
      guard case .bytes(let data) = item else {
        fail(expected("a byte string holding encoded CBOR", item))
        return false
      }
      let embedded: CBORItem
      do {
        if name == "cbor" {
          embedded = try CBORItem.decode(data, limits: limits.embeddedDecodingLimits)
        } else {
          embedded = .array(
            try CBORItem.decodeSequence(data, limits: limits.embeddedDecodingLimits))
        }
      } catch {
        fail(
          "the byte string is not \(name == "cbor" ? "one well-formed CBOR data item" : "a well-formed CBOR sequence"): \(error)"
        )
        return false
      }
      path.append(.embedded)
      defer { path.removeLast() }
      return try matches(controller, embedded, env)

    case "lt", "le", "gt", "ge":
      guard try matches(target, item, env) else { return false }
      guard let limit = try literalValue(controller, env) else {
        throw Abort.schema("The controller of '.\(name)' must be a single numeric value.")
      }
      switch limit {
      case .integer, .float: break
      default: throw Abort.schema("The controller of '.\(name)' must be a single numeric value.")
      }
      guard let order = Self.order(item, limit) else {
        fail("'.\(name)' compares numbers, found \(Diagnostics.describe(item))")
        return false
      }
      let matched: Bool
      switch name {
      case "lt": matched = order < 0
      case "le": matched = order <= 0
      case "gt": matched = order > 0
      default: matched = order >= 0
      }
      if !matched { fail("\(Diagnostics.describe(item)) is not .\(name) \(limit)") }
      return matched

    case "eq", "ne", "default":
      guard try matches(target, item, env) else { return false }
      let equal = try equals(item, controller, env)
      let matched = name == "eq" ? equal : !equal
      if !matched {
        fail(
          name == "eq"
            ? expected("a value equal to \(controller)", item)
            : "\(Diagnostics.describe(item)) must differ from \(controller) (.\(name))")
      }
      return matched

    default:
      throw Abort.unsupported("Unsupported control operator '.\(name)' in '\(type)'.")
    }
  }

  /// RFC 8610 section 3.8.6 equality with the single value of `controller`.
  private func equals(_ item: CBORItem, _ controller: Type2Expression, _ env: Environment?) throws
    -> Bool
  {
    if let literal = try literalValue(controller, env) {
      switch literal {
      case .integer, .float:
        // Top-level numbers compare by value across integer and float.
        return Self.order(item, literal) == 0
      case .text, .bytes:
        return Self.literal(literal, equals: item)
      }
    }
    guard try isSingleValue(controller, env) else {
      throw Abort.schema(
        "The controller '\(controller)' of '.eq', '.ne', or '.default' must denote a single value.")
    }
    // A type with one member equals an item exactly when it contains it.
    return try quietly { try matches(controller, item, env) }
  }

  private func matchesSize(
    _ type: Type1Expression, _ controller: Type2Expression, _ item: CBORItem, _ env: Environment?
  ) throws -> Bool {
    let size: UInt64
    switch item {
    case .bytes(let data):
      size = UInt64(data.count)
    case .text(let text):
      size = UInt64(text.utf8.count)
    case .unsigned(let value):
      // `uint .size N` is `0...256**N` (RFC 8610 section 3.8.1).
      guard case .integer(let count)? = try literalValue(controller, env), !count.isNegative
      else {
        throw Abort.unsupported(
          "'.size' on an unsigned integer is supported only with a single non-negative integer controller; found '\(type)'."
        )
      }
      let matched = count.argument >= 8 || value < (UInt64(1) << (8 * count.argument))
      if !matched { fail("integer \(value) does not fit in \(count.argument) byte(s)") }
      return matched
    default:
      fail(
        "'.size' applies to byte strings, text strings, and unsigned integers, found \(Diagnostics.describe(item))"
      )
      return false
    }
    if try quietly({ try matches(controller, .unsigned(size), env) }) { return true }
    fail("size \(size) is not in \(controller) (.size)")
    return false
  }

  private func matchesBits(
    _ type: Type1Expression, _ controller: Type2Expression, _ item: CBORItem, _ env: Environment?
  ) throws -> Bool {
    func allowed(_ bit: UInt64) throws -> Bool {
      if try quietly({ try matches(controller, .unsigned(bit), env) }) { return true }
      fail("bit \(bit) is set but is not in \(controller) (.bits)")
      return false
    }
    switch item {
    case .bytes(let data):
      for (offset, byte) in data.enumerated() where byte != 0 {
        for bit in 0..<8 where byte & (1 << UInt8(bit)) != 0 {
          guard try allowed(UInt64(offset) * 8 + UInt64(bit)) else { return false }
        }
      }
      return true
    case .unsigned(let value):
      for bit in 0..<64 where value & (UInt64(1) << UInt64(bit)) != 0 {
        guard try allowed(UInt64(bit)) else { return false }
      }
      return true
    default:
      fail(
        "'.bits' applies to byte strings and unsigned integers, found \(Diagnostics.describe(item))"
      )
      return false
    }
  }

  private func regularExpression(_ pattern: String) throws -> NSRegularExpression {
    if let cached = expressions[pattern] { return cached }
    do {
      let expression = try NSRegularExpression(pattern: "\\A(?:\(pattern))\\z", options: [])
      expressions[pattern] = expression
      return expression
    } catch {
      throw Abort.schema(
        "The '.regexp' pattern \(Diagnostics.quoted(pattern)) is not accepted by NSRegularExpression: \(error.localizedDescription)"
      )
    }
  }

  // MARK: - Groups

  /// What a group entry stands for once names are looked up.
  private enum Shape {
    /// One element or member with this value type.
    case value(MemberKey?, TypeExpression, Environment?)
    /// A nested group to match in place.
    case group(GroupExpression, Environment?)
  }

  private func shape(of entry: GroupEntry, _ env: Environment?) throws -> Shape {
    switch entry.kind {
    case .group(let group):
      return .group(group, env)
    case .member(let key?, let type):
      return .value(key, type, env)
    case .member(nil, let type):
      if let (group, groupEnv) = try groupView(type, env) { return .group(group, groupEnv) }
      return .value(nil, type, env)
    }
  }

  /// The group `type` names, when it is a bare reference to one: a group
  /// rule, a generic parameter bound to one, an alias or parentheses around
  /// one, an unwrapped map or array, or an unplugged group socket.
  private func groupView(_ type: TypeExpression, _ env: Environment?) throws
    -> (GroupExpression, Environment?)?
  {
    guard type.choices.count == 1, let only = type.choices.first, only.operation == nil else {
      return nil
    }
    switch only.target {
    case .parenthesized(let inner):
      try enter()
      defer { depth -= 1 }
      return try groupView(inner, env)
    case .name(let name, let arguments):
      try enter()
      defer { depth -= 1 }
      if let binding = env?.bindings[name] {
        return try groupView(.init(choices: [binding.type]), binding.environment)
      }
      guard let rule = rules[name] else {
        // An unplugged group socket is an empty choice: nothing matches it.
        return name.hasPrefix("$$") ? (GroupExpression(choices: []), nil) : nil
      }
      let inner = try bind(rule, arguments, env)
      switch rule.body {
      case .group(let group): return (group, inner)
      case .type(let alias): return try groupView(alias, inner)
      }
    case .unwrap(let name, let arguments):
      if case .group(let group, let groupEnv) = try unwrap(name, arguments, env) {
        return (group, groupEnv)
      }
      return nil
    default:
      return nil
    }
  }

  private enum Unwrapped {
    case type(TypeExpression, Environment?)
    case group(GroupExpression, Environment?)
  }

  /// RFC 8610 section 3.7: the group inside a map or array type, or the type
  /// inside a tag.
  private func unwrap(_ name: String, _ arguments: [Type1Expression], _ env: Environment?) throws
    -> Unwrapped
  {
    try enter()
    defer { depth -= 1 }
    if let binding = env?.bindings[name] {
      return try unwrap(.init(choices: [binding.type]), binding.environment, name)
    }
    guard let rule = rules[name] else {
      throw Abort.schema("'~\(name)' refers to a name that is not defined.")
    }
    guard case .type(let type) = rule.body else {
      throw Abort.schema(
        "'~\(name)' needs a type defined as a map, array, or tag; '\(name)' is a group.")
    }
    return try unwrap(type, try bind(rule, arguments, env), name)
  }

  private func unwrap(_ type: TypeExpression, _ env: Environment?, _ name: String) throws
    -> Unwrapped
  {
    // An alias or parentheses around the definition are looked through.
    if type.choices.count == 1, let only = type.choices.first, only.operation == nil {
      switch only.target {
      case .parenthesized(let inner):
        try enter()
        defer { depth -= 1 }
        return try unwrap(inner, env, name)
      case .name(let alias, let arguments):
        return try unwrap(alias, arguments, env)
      default:
        break
      }
    }
    var groups: [GroupChoice] = []
    var types: [Type1Expression] = []
    for choice in type.choices {
      switch (choice.operation, choice.target) {
      case (nil, .map(let group)), (nil, .array(let group)):
        groups.append(contentsOf: group.choices)
      case (nil, .tag(_, let content)):
        types.append(contentsOf: content.choices)
      default:
        throw Abort.schema(
          "'~\(name)' needs a type defined as a map, array, or tag; found '\(Diagnostics.shortened(choice.description))'."
        )
      }
    }
    if types.isEmpty { return .group(.init(choices: groups), env) }
    if groups.isEmpty { return .type(.init(choices: types), env) }
    throw Abort.schema("'~\(name)' mixes tags with maps or arrays and cannot be unwrapped.")
  }

  /// RFC 8610 section 2.2.2.2: any value a value type of the group can take.
  private func matchesEnumeration(_ group: GroupExpression, _ item: CBORItem, _ env: Environment?)
    throws -> Bool
  {
    try enter()
    defer { depth -= 1 }
    for choice in group.choices {
      for entry in choice.entries {
        switch try shape(of: entry, env) {
        case .value(_, let type, let valueEnv):
          if try quietly({ try matches(type, item, valueEnv) }) { return true }
        case .group(let inner, let innerEnv):
          if try matchesEnumeration(inner, item, innerEnv) { return true }
        }
      }
    }
    return false
  }

  // MARK: - Arrays

  /// What an array match tried, for explaining a failure.
  private final class ArrayContext {
    let items: [CBORItem]
    var furthestFailure = -1
    var failed: [(TypeExpression, Environment?)] = []
    var wanted: [String] = []

    init(_ items: [CBORItem]) {
      self.items = items
    }
  }

  /// Arrays are matched by tracking every position the group can have
  /// reached, entry by entry, so repetition and choice cost a pass over the
  /// positions and never a search over combinations.
  private func matchesArray(_ group: GroupExpression, _ items: [CBORItem], _ env: Environment?)
    throws -> Bool
  {
    let context = ArrayContext(items)
    let ends = try arrayEnds(group, env, from: [0], context)
    if ends.contains(items.count) { return true }
    guard quiet == 0 else { return false }

    let count = items.count
    let reached = ends.max() ?? -1
    if !context.wanted.isEmpty {
      fail(
        "the array has \(count) item\(count == 1 ? "" : "s") but the group needs more; next expected: \(context.wanted.joined(separator: " or "))"
      )
    } else if context.furthestFailure >= 0, context.furthestFailure >= reached {
      let index = context.furthestFailure
      path.append(.index(index))
      defer { path.removeLast() }
      let mark = log.mark
      for (type, typeEnv) in context.failed {
        _ = try matches(type, items[index], typeEnv)
      }
      if context.failed.count > 1 {
        let types = context.failed.map { Diagnostics.shortened($0.0.description, limit: 40) }
        collapse(mark, expected(types.joined(separator: " or "), items[index]))
      }
    } else if reached >= 0, reached < count {
      path.append(.index(reached))
      defer { path.removeLast() }
      fail(
        "unexpected item: the array has \(count) item\(count == 1 ? "" : "s") but the group allows only \(reached)"
      )
    } else {
      fail("the array does not match the group [\(Diagnostics.shortened(group.description))]")
    }
    return false
  }

  private func arrayEnds(
    _ group: GroupExpression, _ env: Environment?, from starts: Set<Int>, _ context: ArrayContext
  ) throws -> Set<Int> {
    try enter()
    defer { depth -= 1 }
    var result = Set<Int>()
    for choice in group.choices {
      var current = starts
      for entry in choice.entries {
        if current.isEmpty { break }
        current = try arrayEnds(entry, env, from: current, context)
      }
      if group.choices.count == 1 { return current }
      result.formUnion(current)
    }
    return result
  }

  private func arrayEnds(
    _ entry: GroupEntry, _ env: Environment?, from starts: Set<Int>, _ context: ArrayContext
  ) throws -> Set<Int> {
    try step()
    let shape = try shape(of: entry, env)

    func once(_ from: Set<Int>) throws -> Set<Int> {
      switch shape {
      case .group(let group, let groupEnv):
        return try arrayEnds(group, groupEnv, from: from, context)
      case .value(_, let type, let valueEnv):
        var next = Set<Int>()
        for position in from {
          guard position < context.items.count else {
            noteWanted(type, context)
            continue
          }
          if try quietly({ try matches(type, context.items[position], valueEnv) }) {
            next.insert(position + 1)
          } else {
            noteFailure(at: position, type, valueEnv, context)
          }
        }
        return next
      }
    }

    guard let occurrence = entry.occurrence else { return try once(starts) }
    let minimum = occurrence.minimum
    // `3*2` asks for at least three and at most two: nothing matches.
    if let maximum = occurrence.maximum, maximum < minimum { return [] }
    if case .value(_, let type, let valueEnv) = shape, starts.count == 1, let start = starts.first {
      // One element type repeated from one position, as in `[* int]`: the
      // reachable positions are a run, found by walking it once.
      return try arrayRun(type, valueEnv, from: start, occurrence, context)
    }
    // Positions reached after at least `minimum` repetitions. A position
    // seen again after more repetitions has less left to do, so it is
    // dropped; that is also what ends repetition of something empty.
    var result = minimum == 0 ? starts : Set<Int>()
    var current = starts
    var count: UInt64 = 0
    while !current.isEmpty {
      if let maximum = occurrence.maximum, count >= maximum { break }
      try step()
      let next = try once(current)
      count += 1
      if count < minimum {
        if next == current {
          // Nothing changes from here to `minimum`.
          result.formUnion(next)
          break
        }
        current = next
        continue
      }
      // Filtered by hand: `subtracting` walks `result`, which would make a
      // long array quadratic.
      let fresh = next.filter { !result.contains($0) }
      result.formUnion(fresh)
      current = fresh
    }
    return result
  }

  /// The positions `occurrence` repetitions of one element type reach from
  /// `start`: `start + k` for every allowed `k` up to the length of the run
  /// of matching elements.
  private func arrayRun(
    _ type: TypeExpression, _ env: Environment?, from start: Int, _ occurrence: Occurrence,
    _ context: ArrayContext
  ) throws -> Set<Int> {
    var reached: [Int] = occurrence.minimum == 0 ? [start] : []
    var position = start
    var count: UInt64 = 0
    while occurrence.maximum.map({ count < $0 }) ?? true {
      try step()
      guard position < context.items.count else {
        noteWanted(type, context)
        break
      }
      guard try quietly({ try matches(type, context.items[position], env) }) else {
        noteFailure(at: position, type, env, context)
        break
      }
      position += 1
      count += 1
      if count >= occurrence.minimum { reached.append(position) }
    }
    return Set(reached)
  }

  private func noteWanted(_ type: TypeExpression, _ context: ArrayContext) {
    guard quiet == 0, context.wanted.count < 4 else { return }
    let wanted = Diagnostics.shortened(type.description, limit: 40)
    if !context.wanted.contains(wanted) { context.wanted.append(wanted) }
  }

  private func noteFailure(
    at position: Int, _ type: TypeExpression, _ env: Environment?, _ context: ArrayContext
  ) {
    guard quiet == 0 else { return }
    if position > context.furthestFailure {
      context.furthestFailure = position
      context.failed = [(type, env)]
    } else if position == context.furthestFailure, context.failed.count < 8 {
      context.failed.append((type, env))
    }
  }

  // MARK: - Maps

  /// What a map match has learned about its members.
  private final class MapContext {
    struct Site {
      let entry: GroupEntry
      let cut: Bool
      let valueType: TypeExpression
      let environment: Environment?
      /// Members whose key and value both match.
      let full: [Int]
      /// Members whose key matches and whose value does not.
      let keyOnly: [Int]
    }

    let pairs: [CBORItemPair]
    /// Members a later entry wanted after an earlier one had taken them,
    /// with when each was last wanted.
    var contended: [Int: Int] = [:]
    var clock = 0
    var sites: [Site] = []
    var siteIndexes: [Int: [Int]] = [:]

    init(_ pairs: [CBORItemPair]) {
      self.pairs = pairs
    }
  }

  private typealias Continuation = (MemberSet) throws -> Bool

  /// Maps have no order, so each keyed entry picks its members out of those
  /// still unclaimed and the rest of the group continues with the remainder.
  /// An entry first claims every member it can. It gives one back only when
  /// the continuation failed and a later entry was seen wanting that member,
  /// which keeps ordinary structs and tables linear while still finding any
  /// assignment that exists.
  private func matchesMap(_ group: GroupExpression, _ pairs: [CBORItemPair], _ env: Environment?)
    throws -> Bool
  {
    let context = MapContext(pairs)
    let matched = try mapGroup(group, env, context, MemberSet(full: pairs.count)) { $0.isEmpty }
    if !matched, quiet == 0 { try explainMap(group, env, context) }
    return matched
  }

  private func mapGroup(
    _ group: GroupExpression, _ env: Environment?, _ context: MapContext, _ state: MemberSet,
    _ continuation: Continuation
  ) throws -> Bool {
    try enter()
    defer { depth -= 1 }
    for choice in group.choices {
      if try mapSequence(choice.entries[...], env, context, state, continuation) { return true }
    }
    return false
  }

  private func mapSequence(
    _ entries: ArraySlice<GroupEntry>, _ env: Environment?, _ context: MapContext,
    _ state: MemberSet, _ continuation: Continuation
  ) throws -> Bool {
    guard let first = entries.first else { return try continuation(state) }
    let rest = entries.dropFirst()
    return try mapEntry(first, env, context, state) { remaining in
      try self.mapSequence(rest, env, context, remaining, continuation)
    }
  }

  private func mapEntry(
    _ entry: GroupEntry, _ env: Environment?, _ context: MapContext, _ state: MemberSet,
    _ continuation: Continuation
  ) throws -> Bool {
    try enter()
    defer { depth -= 1 }
    var minimum = entry.occurrence?.minimum ?? 1
    var maximum = entry.occurrence == nil ? 1 : entry.occurrence?.maximum
    var current = entry
    var currentEnv = env
    // Each group looked through counts as nesting, so a group that is only
    // an alias of itself runs into the depth limit and not the step limit.
    var lookedThrough = 0
    defer { depth -= lookedThrough }
    while true {
      // `3*2` asks for at least three and at most two: nothing matches.
      if let maximum, maximum < minimum { return false }
      switch try shape(of: current, currentEnv) {
      case .value(let key, let type, let valueEnv):
        guard let key else {
          throw Abort.schema(
            "The group entry '\(Diagnostics.shortened(current.description))' has no member key, so it can match an array element but not a map member."
          )
        }
        return try mapKeyed(
          current, key, type, valueEnv, minimum, maximum, context, state, continuation)
      case .group(let group, let groupEnv):
        // `* (k => v)` and `* name` with `name = (k => v)` are the entry
        // itself with the occurrence moved onto it.
        if group.choices.count == 1, let choice = group.choices.first,
          choice.entries.count == 1, let inner = choice.entries.first
        {
          if minimum == 1, maximum == 1 {
            minimum = inner.occurrence?.minimum ?? 1
            maximum = inner.occurrence == nil ? 1 : inner.occurrence?.maximum
            current = inner
            currentEnv = groupEnv
            try enter()
            lookedThrough += 1
            continue
          }
          if inner.occurrence == nil {
            current = inner
            currentEnv = groupEnv
            try enter()
            lookedThrough += 1
            continue
          }
        }
        return try mapRepeat(group, groupEnv, minimum, maximum, 0, context, state, continuation)
      }
    }
  }

  private func mapRepeat(
    _ group: GroupExpression, _ env: Environment?, _ minimum: UInt64, _ maximum: UInt64?,
    _ count: UInt64, _ context: MapContext, _ state: MemberSet, _ continuation: Continuation
  ) throws -> Bool {
    try enter()
    defer { depth -= 1 }
    if maximum.map({ count < $0 }) ?? true {
      let again = try mapGroup(group, env, context, state) { remaining in
        // A repetition that claims nothing would repeat forever; it
        // satisfies any remaining minimum at once.
        if remaining.count == state.count { return try continuation(remaining) }
        return try self.mapRepeat(
          group, env, minimum, maximum, count + 1, context, remaining, continuation)
      }
      if again { return true }
    }
    return count >= minimum ? try continuation(state) : false
  }

  private func site(
    _ entry: GroupEntry, _ key: MemberKey, _ valueType: TypeExpression, _ env: Environment?,
    _ context: MapContext
  ) throws -> MapContext.Site {
    let identifier = entry.identifier.value
    for index in context.siteIndexes[identifier] ?? []
    where context.sites[index].environment === env {
      return context.sites[index]
    }
    var full: [Int] = []
    var keyOnly: [Int] = []
    try quietly {
      for (member, pair) in context.pairs.enumerated() {
        try step()
        guard try matches(key.type, pair.key, env) else { continue }
        if try matches(valueType, pair.value, env) {
          full.append(member)
        } else {
          keyOnly.append(member)
        }
      }
    }
    let site = MapContext.Site(
      entry: entry, cut: key.cut, valueType: valueType, environment: env, full: full,
      keyOnly: keyOnly)
    context.siteIndexes[identifier, default: []].append(context.sites.count)
    context.sites.append(site)
    return site
  }

  private func mapKeyed(
    _ entry: GroupEntry, _ key: MemberKey, _ valueType: TypeExpression, _ env: Environment?,
    _ minimum: UInt64, _ maximum: UInt64?, _ context: MapContext, _ state: MemberSet,
    _ continuation: Continuation
  ) throws -> Bool {
    let site = try site(entry, key, valueType, env, context)
    if key.cut {
      // RFC 8610 section 3.5.4: the key locks the member to this entry, so
      // a value that does not fit cannot be picked up by a later entry.
      for member in site.keyOnly where state.contains(member) { return false }
    }
    try charge(site.full.count + site.keyOnly.count)
    var available: [Int] = []
    for member in site.full {
      if state.contains(member) {
        available.append(member)
      } else {
        context.clock += 1
        context.contended[member] = context.clock
      }
    }
    guard UInt64(available.count) >= minimum else { return false }

    // Selections already tried. Nothing is recorded until a second
    // selection is on the cards, which for most entries is never.
    var tried = Set<[Int]>()
    var remembering = false
    func attempt(_ chosen: [Int]) throws -> Bool {
      if remembering, !tried.insert(chosen).inserted { return false }
      try enter()
      defer { depth -= 1 }
      try charge(chosen.count)
      var remaining = state
      for member in chosen { remaining.remove(member) }
      if try continuation(remaining) { return true }
      guard UInt64(chosen.count) > minimum, !context.contended.isEmpty else { return false }
      // Give back the member wanted most recently first: it is the one the
      // entry that just failed was looking for.
      let wanted = chosen.compactMap { member in
        context.contended[member].map { (member: member, time: $0) }
      }.sorted { $0.time > $1.time }
      guard !wanted.isEmpty else { return false }
      if !remembering {
        remembering = true
        tried.insert(chosen)
      }
      for candidate in wanted {
        if try attempt(chosen.filter { $0 != candidate.member }) { return true }
      }
      return false
    }

    guard let maximum, UInt64(available.count) > maximum else {
      return try attempt(available)
    }
    // More members fit than the entry may take. The first `maximum` are the
    // usual answer; after that, every other selection is tried.
    let size = Int(maximum)
    remembering = true
    if try attempt(Array(available.prefix(size))) { return true }
    var chosen: [Int] = []
    func select(from start: Int, _ needed: Int) throws -> Bool {
      if needed == 0 { return try attempt(chosen) }
      guard available.count - start >= needed else { return false }
      try enter()
      defer { depth -= 1 }
      for index in start...(available.count - needed) {
        chosen.append(available[index])
        let found = try select(from: index + 1, needed - 1)
        chosen.removeLast()
        if found { return true }
      }
      return false
    }
    return try select(from: 0, size)
  }

  // MARK: - Explaining a map failure

  /// Visits every keyed entry the group can reach, so each has a site.
  private func visitSites(
    _ group: GroupExpression, _ env: Environment?, _ context: MapContext, _ level: Int
  ) throws {
    guard level < 12 else { return }
    for choice in group.choices {
      for entry in choice.entries {
        switch try shape(of: entry, env) {
        case .value(let key?, let type, let valueEnv):
          _ = try site(entry, key, type, valueEnv, context)
        case .value(nil, _, _):
          break
        case .group(let inner, let innerEnv):
          try visitSites(inner, innerEnv, context, level + 1)
        }
      }
    }
  }

  /// The required entries of the most nearly satisfied choice that no
  /// member matches.
  private func missingEntries(
    _ group: GroupExpression, _ env: Environment?, _ context: MapContext, _ level: Int
  ) throws -> [String] {
    guard level < 12 else { return [] }
    var best: [String]?
    for choice in group.choices {
      var missing: [String] = []
      for entry in choice.entries where (entry.occurrence?.minimum ?? 1) >= 1 {
        switch try shape(of: entry, env) {
        case .value(let key?, let type, let valueEnv):
          if try site(entry, key, type, valueEnv, context).full.isEmpty,
            try site(entry, key, type, valueEnv, context).keyOnly.isEmpty
          {
            missing.append(Diagnostics.shortened(key.type.description, limit: 48))
          }
        case .value(nil, _, _):
          break
        case .group(let inner, let innerEnv):
          missing.append(contentsOf: try missingEntries(inner, innerEnv, context, level + 1))
        }
      }
      if best.map({ missing.count < $0.count }) ?? true { best = missing }
    }
    return best ?? []
  }

  private func explainMap(_ group: GroupExpression, _ env: Environment?, _ context: MapContext)
    throws
  {
    try visitSites(group, env, context, 0)
    let count = context.pairs.count
    var keyMatched = Array(repeating: false, count: count)
    // Whether some entry takes the member whole, and whether one that locks
    // its key does. A wildcard after a cut does not rescue the member.
    var fullyMatched = Array(repeating: false, count: count)
    var fullyMatchedByCut = Array(repeating: false, count: count)
    var firstKeySite = Array(repeating: -1, count: count)
    var firstCutSite = Array(repeating: -1, count: count)
    for (index, site) in context.sites.enumerated() {
      for member in site.full {
        keyMatched[member] = true
        fullyMatched[member] = true
        if site.cut { fullyMatchedByCut[member] = true }
      }
      for member in site.keyOnly {
        keyMatched[member] = true
        if firstKeySite[member] < 0 { firstKeySite[member] = index }
        if site.cut, firstCutSite[member] < 0 { firstCutSite[member] = index }
      }
    }
    var explained = false
    for (member, pair) in context.pairs.enumerated() {
      if !keyMatched[member] {
        fail(
          "unexpected member: no entry of the map allows the key \(Diagnostics.keyComponent(pair.key))"
        )
        explained = true
        continue
      }
      let blocking: Int
      if !fullyMatchedByCut[member], firstCutSite[member] >= 0 {
        blocking = firstCutSite[member]
      } else if !fullyMatched[member] {
        blocking = firstKeySite[member]
      } else {
        continue
      }
      if blocking >= 0 {
        let site = context.sites[blocking]
        path.append(.key(pair.key))
        defer { path.removeLast() }
        let mark = log.mark
        let depthBefore = log.bestDepth
        _ = try matches(site.valueType, pair.value, site.environment)
        if log.bestDepth == depthBefore, log.mark.count == mark.count {
          fail(expected(site.valueType.description, pair.value))
        }
        explained = true
      }
    }
    for key in try missingEntries(group, env, context, 0).prefix(8) {
      fail("missing required member \(key)")
      explained = true
    }
    if !explained {
      fail(
        "the members of the map cannot be assigned to the entries of { \(Diagnostics.shortened(group.description)) }; check occurrence limits and overlapping entries"
      )
    }
  }
}

extension String {
  /// The string for `bytes` when they are valid UTF-8.
  fileprivate init?(validatingUTF8Bytes bytes: [UInt8]) {
    var decoder = UTF8()
    var iterator = bytes.makeIterator()
    var scalars = String.UnicodeScalarView()
    while true {
      switch decoder.decode(&iterator) {
      case .scalarValue(let scalar): scalars.append(scalar)
      case .emptyInput:
        self = String(scalars)
        return
      case .error: return nil
      }
    }
  }
}
