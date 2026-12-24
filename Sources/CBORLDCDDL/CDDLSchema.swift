import CBORLD
import Foundation

/// A CDDL syntax or definition error, with where it is in the source.
public struct CDDLParseError: Error, Sendable, Hashable, Codable, CustomStringConvertible,
  LocalizedError
{
  /// The 1-based line.
  public let line: Int
  /// The 1-based column, counted in Unicode scalars.
  public let column: Int
  /// What is wrong at that position.
  public let message: String

  /// Creates an error at a 1-based line and column.
  public init(line: Int, column: Int, message: String) {
    self.line = line
    self.column = column
    self.message = message
  }

  /// `line:column: message`.
  public var description: String { "\(line):\(column): \(message)" }

  /// Same as ``description``.
  public var errorDescription: String? { description }
}

/// Bounds on the work one ``CDDLSchema/validate(_:rule:limits:)`` call may do.
///
/// CDDL matching can recurse without consuming input (`a = a`) and can
/// backtrack exponentially (overlapping map entries, repeated choices), so a
/// schema or an item from an untrusted source must not be able to hang or
/// crash the validator. Reaching a bound ends validation with a
/// ``CDDLValidationError/Kind/resourceLimit`` error; it never reports the
/// item as valid.
public struct CDDLValidationLimits: Sendable, Hashable, Codable {
  /// Maximum nesting of rule, type, and group evaluations. Values above
  /// ``maximumSupportedDepth`` are treated as that value.
  public var maximumDepth: Int
  /// Maximum number of matching steps: one per type tried against an item
  /// and one per group entry applied.
  public var maximumSteps: Int
  /// Maximum number of errors reported for an item that does not match.
  public var maximumErrors: Int
  /// Limits for decoding the byte strings that `.cbor` and `.cborseq`
  /// look inside.
  public var embeddedDecodingLimits: CBORLDDecodingLimits
  /// Whether `.regexp` is evaluated. `NSRegularExpression` has no time
  /// limit, so turn this off when the schema or the text it is matched
  /// against comes from a source you do not trust. When off, reaching a
  /// `.regexp` ends validation with an
  /// ``CDDLValidationError/Kind/unsupported`` error.
  public var allowsRegularExpressions: Bool

  /// The largest ``maximumDepth`` honored. Validation runs on a thread whose
  /// stack is sized from the depth, and this keeps that stack bounded.
  public static let maximumSupportedDepth = 16_384

  /// Creates limits; the defaults suit items of up to a few million nodes.
  public init(
    maximumDepth: Int = 1_024,
    maximumSteps: Int = 10_000_000,
    maximumErrors: Int = 32,
    embeddedDecodingLimits: CBORLDDecodingLimits = .init(),
    allowsRegularExpressions: Bool = true
  ) {
    self.maximumDepth = maximumDepth
    self.maximumSteps = maximumSteps
    self.maximumErrors = maximumErrors
    self.embeddedDecodingLimits = embeddedDecodingLimits
    self.allowsRegularExpressions = allowsRegularExpressions
  }
}

/// One reason an item did not validate.
public struct CDDLValidationError: Sendable, Hashable, Codable, CustomStringConvertible {
  /// Why validation did not report the item as valid.
  public enum Kind: String, Sendable, Hashable, Codable, CaseIterable {
    /// The item is not in the type the schema defines.
    case mismatch
    /// A ``CDDLValidationLimits`` bound was reached before a verdict.
    case resourceLimit
    /// The schema uses a construct this validator does not implement, so no
    /// verdict is possible.
    case unsupported
    /// The schema or the request is not usable as written: an unknown rule
    /// name, a group where a type is needed, a range between an integer and
    /// a float, and the like.
    case schema
  }

  /// Whether this is a mismatch or a reason no verdict was reached.
  public let kind: Kind
  /// Where in the item, as `/`-separated array indexes and map keys in the
  /// style of a JSON Pointer. The root is the empty string. Text keys escape
  /// `~` as `~0` and `/` as `~1`; other keys appear in diagnostic notation.
  /// `(cbor)` marks the step into a byte string decoded by `.cbor` or
  /// `.cborseq`.
  public let path: String
  /// The innermost named rule being matched, when there is one.
  public let rule: String?
  /// What was expected and what was found, or what stopped validation.
  public let message: String

  /// Creates an error.
  public init(kind: Kind, path: String, rule: String?, message: String) {
    self.kind = kind
    self.path = path
    self.rule = rule
    self.message = message
  }

  /// `path: message [rule name]`, with `(root)` for the empty path.
  public var description: String {
    let location = path.isEmpty ? "(root)" : path
    return "\(location): \(message)" + (rule.map { " [rule \($0)]" } ?? "")
  }
}

/// The outcome of validating one item.
public struct CDDLValidationResult: Sendable, Hashable, Codable {
  /// True only when the item was matched in full against the rule.
  public let isValid: Bool
  /// Empty exactly when ``isValid`` is true.
  public let errors: [CDDLValidationError]

  /// Creates a result.
  public init(isValid: Bool, errors: [CDDLValidationError]) {
    self.isValid = isValid
    self.errors = errors
  }

  /// Whether validation reached a verdict. False when a limit, an
  /// unsupported construct, or an unusable schema stopped it, in which case
  /// ``isValid`` is false but the item was not shown to be a mismatch.
  public var isConclusive: Bool {
    errors.allSatisfy { $0.kind == .mismatch }
  }
}

/// A parsed CDDL specification (RFC 8610) that validates ``CBORItem`` values.
///
/// ```swift
/// let schema = try CDDLSchema("""
///   person = { name: tstr, ? age: uint }
///   """)
/// let result = schema.validate(["name": "Ada", "age": 36])
/// precondition(result.isValid)
/// ```
///
/// The standard prelude of RFC 8610 Appendix D is always available and its
/// names cannot be given another definition. Every name a rule refers to
/// must be defined, except sockets (`$name`, `$$name`), which are empty
/// until plugged.
///
/// ## Matching model
///
/// - Arrays and maps match when *some* assignment of elements or members to
///   group entries satisfies the group. This is the generative reading of
///   the grammar; it accepts everything strict PEG matching accepts and also
///   specifications such as `[* int, int]` that a greedy matcher can never
///   satisfy.
/// - `float16`, `float32`, and `float64` (`#7.25`, `#7.26`, `#7.27`) match by
///   the width the item was encoded in, which ``CBORFloat`` records. RFC 8610
///   section 2.2.3 defines them over values instead, so a value representable
///   in half precision but encoded in 64 bits is `float64` here and not
///   `float16`.
/// - Text is compared by its UTF-8 bytes, never after Unicode normalization.
/// - A cut (`^ =>`, or the `:` shorthand) locks a member to its entry within
///   the group choice being tried: if the key matches and the value does
///   not, that choice fails.
///
/// ## Control operators
///
/// `.size`, `.bits`, `.regexp`, `.cbor`, `.cborseq`, `.within`, `.and`, `.lt`,
/// `.le`, `.gt`, `.ge`, `.eq`, `.ne`, and `.default` from RFC 8610, and `.plus`,
/// `.cat`, `.det`, and `.feature` from RFC 9165. `.feature` matches its target
/// and does not report which features an item uses. Any other operator,
/// including `.abnf` and `.abnfb`, parses but ends validation with an
/// ``CDDLValidationError/Kind/unsupported`` error.
///
/// `.regexp` is evaluated by `NSRegularExpression` (ICU syntax), anchored at
/// both ends, where RFC 8610 specifies XSD regular expressions. Patterns
/// written in the common subset behave the same. They differ where XSD
/// treats `^` and `$` as literal characters (ICU: anchors), in `\w` and
/// `\s` (the two define them over different sets of characters), in `.`
/// (ICU excludes more line terminators), in character class subtraction
/// (XSD `[a-z-[aeiou]]`, ICU `[a-z--[aeiou]]`), in block escapes (XSD
/// `\p{IsBasicLatin}`, ICU `\p{InBasicLatin}`), and in `\i` and `\c`, which
/// ICU lacks. ICU also accepts syntax XSD does not: lazy and possessive
/// quantifiers, lookaround, and backreferences. A pattern that relies on
/// any of these can therefore accept or reject text differently from an
/// XSD engine. `NSRegularExpression` has no time limit, so a pattern prone
/// to catastrophic backtracking is not bounded by ``CDDLValidationLimits``;
/// use `.regexp` only from schemas you trust.
public struct CDDLSchema: Sendable {
  let rules: [String: Rule]

  /// The names of the rules the source defines, in order of first
  /// definition. Prelude names are not included.
  public let ruleNames: [String]

  /// The first rule, which RFC 8610 section 2.2.4 makes the root type.
  public let rootRuleName: String

  /// Parses `source` and checks that every name it uses is defined.
  ///
  /// - Throws: ``CDDLParseError`` with the line and column of the first
  ///   problem.
  public init(_ source: String) throws {
    let compiled = try LargeStack.run(bytes: LargeStack.parserBytes) {
      SchemaCompiler.compile(source)
    }.get()
    rules = compiled.rules
    ruleNames = compiled.ruleNames
    rootRuleName = compiled.rootRuleName
  }

  /// Whether `name` can be passed as the rule to ``validate(_:rule:limits:)``
  /// without an unknown-name error: a rule of the source, or a prelude name.
  public func hasRule(named name: String) -> Bool {
    rules[name] != nil
  }

  /// Validates `item` against a rule.
  ///
  /// Matching runs on a helper thread whose stack is sized from
  /// `limits.maximumDepth`, and this call blocks until it finishes, so the
  /// caller's own stack depth does not matter.
  ///
  /// - Parameters:
  ///   - item: The data item to check.
  ///   - rule: The rule to match, or `nil` for the first rule of the
  ///     specification. Prelude names such as `"uint"` are accepted.
  ///   - limits: Bounds on recursion and matching work.
  /// - Returns: A result that is valid only when the item was matched in
  ///   full. Limits, unsupported constructs, and unusable schemas are
  ///   reported as errors of their own ``CDDLValidationError/Kind``.
  public func validate(
    _ item: CBORItem,
    rule: String? = nil,
    limits: CDDLValidationLimits = .init()
  ) -> CDDLValidationResult {
    let rules = self.rules
    let name = rule ?? rootRuleName
    let depth = Matcher.effectiveDepth(limits)
    let handle = ItemHandle(item)
    return LargeStack.run(bytes: LargeStack.matcherBytes(depth: depth)) {
      handle.withItem { Matcher.validate($0, rule: name, rules: rules, limits: limits) }
    }
  }
}

/// Lends an item to the validation thread and takes it back before the
/// thread reports its result, so that thread never ends up holding the last
/// reference to the caller's item.
private final class ItemHandle: @unchecked Sendable {
  private var item: CBORItem?

  init(_ item: CBORItem) {
    self.item = item
  }

  /// Called once, from the validation thread, while the caller is blocked.
  func withItem(_ body: (CBORItem) -> CDDLValidationResult) -> CDDLValidationResult {
    defer { item = nil }
    guard let item else {
      return .init(
        isValid: false,
        errors: [.init(kind: .schema, path: "", rule: nil, message: "The item is not available.")])
    }
    return body(item)
  }
}

/// A named rule after `/=` and `//=` definitions have been merged into it.
struct Rule: Sendable {
  enum Body: Sendable, Hashable {
    case type(TypeExpression)
    case group(GroupExpression)
  }

  var name: String
  var parameters: [String]
  var body: Body
  var isPrelude: Bool
  /// What `=` defined the rule as, kept to tell an identical redefinition
  /// from a conflicting one.
  var definition: ParsedRule.Body?
}

struct CompiledSchema: Sendable {
  var rules: [String: Rule]
  var ruleNames: [String]
  var rootRuleName: String
}

enum SchemaCompiler {
  /// RFC 8610 Appendix D, Figure 14, verbatim.
  static let preludeSource = """
    any = #

    uint = #0
    nint = #1
    int = uint / nint

    bstr = #2
    bytes = bstr
    tstr = #3
    text = tstr

    tdate = #6.0(tstr)
    time = #6.1(number)
    number = int / float
    biguint = #6.2(bstr)
    bignint = #6.3(bstr)
    bigint = biguint / bignint
    integer = int / bigint
    unsigned = uint / biguint
    decfrac = #6.4([e10: int, m: integer])
    bigfloat = #6.5([e2: int, m: integer])
    eb64url = #6.21(any)
    eb64legacy = #6.22(any)
    eb16 = #6.23(any)
    encoded-cbor = #6.24(bstr)
    uri = #6.32(tstr)
    b64url = #6.33(tstr)
    b64legacy = #6.34(tstr)
    regexp = #6.35(tstr)
    mime-message = #6.36(tstr)
    cbor-any = #6.55799(any)

    float16 = #7.25
    float32 = #7.26
    float64 = #7.27
    float16-32 = float16 / float32
    float32-64 = float32 / float64
    float = float16-32 / float64

    false = #7.20
    true = #7.21
    bool = false / true
    nil = #7.22
    null = nil
    undefined = #7.23
    """

  /// Entry identifiers: the source counts from 0, the prelude from here, and
  /// entries the compiler makes up from `syntheticBase`.
  private static let preludeBase = 1 << 32
  private static let syntheticBase = 1 << 40

  private static let prelude: Result<[String: Rule], Parser.Failure> = {
    var parser = Parser(preludeSource, firstIdentifier: preludeBase)
    do {
      var rules: [String: Rule] = [:]
      for parsed in try parser.parseRules() {
        guard case .type(let type) = parsed.body else { continue }
        rules[parsed.name] = Rule(
          name: parsed.name, parameters: [], body: .type(type), isPrelude: true, definition: nil)
      }
      return .success(rules)
    } catch let failure as Parser.Failure {
      return .failure(failure)
    } catch {
      return .failure(.init(offset: 0, message: "\(error)"))
    }
  }()

  static func compile(_ source: String) -> Result<CompiledSchema, CDDLParseError> {
    do {
      return .success(try build(source))
    } catch let failure as Parser.Failure {
      let location = Parser.location(of: failure.offset, in: source)
      return .failure(
        CDDLParseError(line: location.line, column: location.column, message: failure.message))
    } catch {
      return .failure(CDDLParseError(line: 1, column: 1, message: "\(error)"))
    }
  }

  private static func build(_ source: String) throws -> CompiledSchema {
    let prelude: [String: Rule]
    switch Self.prelude {
    case .success(let rules): prelude = rules
    case .failure(let failure):
      throw Parser.Failure(
        offset: 0, message: "The built-in prelude failed to parse: \(failure.message)")
    }
    var parser = Parser(source)
    let parsedRules = try parser.parseRules()

    var rules: [String: Rule] = [:]
    var names: [String] = []
    var positions: [String: Int] = [:]
    var synthetic = syntheticBase

    for parsed in parsedRules {
      func failure(_ message: String) -> Parser.Failure {
        .init(offset: parsed.position, message: message)
      }
      if let builtin = prelude[parsed.name] {
        // The prelude is fixed. Writing one of its rules out again, as RFC
        // 8610 itself does in examples, changes nothing and is accepted.
        guard parsed.assignment == .define, parsed.parameters.isEmpty,
          case .type(let type) = parsed.body, builtin.body == .type(type)
        else {
          throw failure(
            "'\(parsed.name)' is defined by the standard prelude (RFC 8610 Appendix D) and cannot be given a different definition."
          )
        }
        if positions[parsed.name] == nil {
          names.append(parsed.name)
          positions[parsed.name] = parsed.position
        }
        continue
      }
      guard var rule = rules[parsed.name] else {
        let body: Rule.Body
        switch parsed.body {
        case .type(let type): body = .type(type)
        case .group(let entry): body = .group(.init(choices: [.init(entries: [entry])]))
        }
        rules[parsed.name] = Rule(
          name: parsed.name, parameters: parsed.parameters, body: body, isPrelude: false,
          definition: parsed.assignment == .define ? parsed.body : nil)
        names.append(parsed.name)
        positions[parsed.name] = parsed.position
        continue
      }
      guard rule.parameters == parsed.parameters else {
        throw failure(
          "Rule '\(parsed.name)' is extended with generic parameters that differ from its first definition."
        )
      }
      switch parsed.assignment {
      case .define:
        // RFC 8610 Appendix C: an error only when the expression differs.
        guard rule.definition == parsed.body else {
          throw failure(
            "Rule '\(parsed.name)' is already defined; use '/=' or '//=' to add a choice to it.")
        }
      case .typeChoice:
        guard case .type(var type) = rule.body, case .type(let addition) = parsed.body else {
          throw failure("Rule '\(parsed.name)' is a group; add group choices with '//='.")
        }
        type.choices.append(contentsOf: addition.choices)
        rule.body = .type(type)
        rule.definition = nil
      case .groupChoice:
        guard case .group(let entry) = parsed.body else { continue }
        var group: GroupExpression
        switch rule.body {
        case .group(let existing):
          group = existing
        case .type(let type):
          // `a = b` followed by `a //= ...`: `b` was a group all along.
          let first = GroupEntry(
            occurrence: nil, kind: .member(nil, type), identifier: .init(value: synthetic))
          synthetic += 1
          group = .init(choices: [.init(entries: [first])])
        }
        group.choices.append(.init(entries: [entry]))
        rule.body = .group(group)
        rule.definition = nil
      }
      rules[parsed.name] = rule
    }

    guard let root = names.first else {
      throw Parser.Failure(offset: 0, message: "A CDDL specification needs at least one rule.")
    }
    for (name, rule) in prelude { rules[name] = rule }

    for name in names {
      guard let rule = rules[name] else { continue }
      let checker = ReferenceChecker(
        rules: rules, scope: Set(rule.parameters), fallback: positions[name] ?? 0)
      switch rule.body {
      case .type(let type): try checker.check(type)
      case .group(let group): try checker.check(group)
      }
    }
    return CompiledSchema(rules: rules, ruleNames: names, rootRuleName: root)
  }
}

/// Verifies that every name a rule body uses is a generic parameter, a rule
/// with the right number of generic arguments, or a socket.
private struct ReferenceChecker {
  let rules: [String: Rule]
  let scope: Set<String>
  let fallback: Int

  func check(_ type: TypeExpression) throws {
    for choice in type.choices { try check(choice) }
  }

  func check(_ type: Type1Expression) throws {
    try check(type.target, at: type.position.offset)
    if let operation = type.operation {
      try check(operation.controller, at: type.position.offset)
    }
  }

  func check(_ group: GroupExpression) throws {
    for choice in group.choices {
      for entry in choice.entries {
        switch entry.kind {
        case .member(let key, let type):
          if let key { try check(key.type) }
          try check(type)
        case .group(let inner):
          try check(inner)
        }
      }
    }
  }

  private func check(_ type: Type2Expression, at offset: Int) throws {
    switch type {
    case .value, .major, .any:
      break
    case .name(let name, let arguments), .unwrap(let name, let arguments),
      .enumerationName(let name, let arguments):
      try check(name: name, arguments: arguments, at: offset)
    case .parenthesized(let inner), .tag(_, let inner):
      try check(inner)
    case .map(let group), .array(let group), .enumeration(let group):
      try check(group)
    }
  }

  private func check(name: String, arguments: [Type1Expression], at offset: Int) throws {
    if scope.contains(name) {
      guard arguments.isEmpty else {
        throw Parser.Failure(
          offset: offset, message: "Generic parameter '\(name)' cannot take generic arguments.")
      }
    } else if let rule = rules[name] {
      guard rule.parameters.count == arguments.count else {
        throw Parser.Failure(
          offset: offset,
          message:
            "Rule '\(name)' takes \(rule.parameters.count) generic argument(s) but \(arguments.count) are given."
        )
      }
    } else if name.hasPrefix("$") {
      guard arguments.isEmpty else {
        throw Parser.Failure(
          offset: offset, message: "The undefined socket '\(name)' cannot take generic arguments.")
      }
    } else {
      throw Parser.Failure(offset: offset, message: "Undefined name '\(name)'.")
    }
    for argument in arguments { try check(argument) }
  }
}

/// Runs work on a thread with a stack sized for it.
///
/// Parsing and matching are recursive, and their callers may be on threads
/// with as little as 512 KiB of stack (Swift concurrency's pool, secondary
/// threads on Apple platforms). A dedicated thread makes the depth limits
/// the only thing that bounds recursion.
enum LargeStack {
  /// Enough for ``Parser/maximumNesting`` levels of the grammar.
  static let parserBytes = 16 * 1_024 * 1_024

  /// Stack reserved per level of ``CDDLValidationLimits/maximumDepth``. One
  /// level is a handful of frames; unoptimized builds use the most.
  static let bytesPerLevel = 16 * 1_024

  static func matcherBytes(depth: Int) -> Int {
    max(1_024 * 1_024, depth * bytesPerLevel)
  }

  private final class Box<Value: Sendable>: @unchecked Sendable {
    private let condition = NSCondition()
    private var value: Value?

    func set(_ newValue: Value) {
      condition.lock()
      value = newValue
      condition.signal()
      condition.unlock()
    }

    func wait() -> Value {
      condition.lock()
      defer { condition.unlock() }
      while true {
        if let value { return value }
        condition.wait()
      }
    }
  }

  static func run<Value: Sendable>(bytes: Int, _ body: @escaping @Sendable () -> Value) -> Value {
    let box = Box<Value>()
    let thread = Thread { box.set(body()) }
    thread.stackSize = bytes
    thread.start()
    return box.wait()
  }
}
