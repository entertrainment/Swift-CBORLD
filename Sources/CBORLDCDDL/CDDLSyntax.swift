import CBORLD
import Foundation

// The abstract syntax tree the parser builds from RFC 8610 Appendix B, and
// the printer that turns it back into CDDL text for error messages.
//
// Names follow the grammar: `type` is `TypeExpression`, `type1` is
// `Type1Expression`, `type2` is `Type2Expression`, `group` is
// `GroupExpression`, `grpchoice` is `GroupChoice`, and `grpent` is
// `GroupEntry`.

/// A UTF-8 byte offset into CDDL source. It never takes part in equality or
/// hashing, so two expressions that differ only in where they were written
/// compare equal. Rule redefinition relies on that.
struct SourceOffset: Sendable, Hashable {
  var offset: Int

  static func == (lhs: Self, rhs: Self) -> Bool { true }
  func hash(into hasher: inout Hasher) {}
}

/// The parser's number for a group entry, used as a cache key while
/// matching. Like ``SourceOffset`` it is ignored by equality.
struct EntryIdentifier: Sendable, Hashable {
  var value: Int

  static func == (lhs: Self, rhs: Self) -> Bool { true }
  func hash(into hasher: inout Hasher) {}
}

/// An integer in the CBOR range -2^64 ... 2^64 - 1.
///
/// Stored the way CBOR stores it: a non-negative integer is its `argument`
/// and a negative integer is `-1 - argument`.
struct IntegerValue: Sendable, Hashable, Comparable, CustomStringConvertible {
  var isNegative: Bool
  var argument: UInt64

  init(isNegative: Bool, argument: UInt64) {
    self.isNegative = isNegative
    self.argument = argument
  }

  init(_ value: UInt64) {
    self.init(isNegative: false, argument: value)
  }

  /// The integer when `item` is an unsigned or negative integer.
  init?(_ item: CBORItem) {
    switch item {
    case .unsigned(let value): self.init(isNegative: false, argument: value)
    case .negative(let argument): self.init(isNegative: true, argument: argument)
    default: return nil
    }
  }

  static func < (lhs: Self, rhs: Self) -> Bool {
    switch (lhs.isNegative, rhs.isNegative) {
    case (false, false): lhs.argument < rhs.argument
    case (true, true): lhs.argument > rhs.argument
    case (true, false): true
    case (false, true): false
    }
  }

  /// The sum, or `nil` when it leaves the CBOR integer range.
  func adding(_ other: Self) -> Self? {
    switch (isNegative, other.isNegative) {
    case (false, false):
      let (sum, overflow) = argument.addingReportingOverflow(other.argument)
      return overflow ? nil : Self(isNegative: false, argument: sum)
    case (true, true):
      // (-1 - a) + (-1 - b) = -1 - (a + b + 1)
      let (partial, first) = argument.addingReportingOverflow(other.argument)
      let (sum, second) = partial.addingReportingOverflow(1)
      return first || second ? nil : Self(isNegative: true, argument: sum)
    case (false, true):
      return Self.mixed(positive: argument, negativeArgument: other.argument)
    case (true, false):
      return Self.mixed(positive: other.argument, negativeArgument: argument)
    }
  }

  /// `positive + (-1 - negativeArgument)`.
  private static func mixed(positive: UInt64, negativeArgument: UInt64) -> Self {
    positive > negativeArgument
      ? Self(isNegative: false, argument: positive - negativeArgument - 1)
      : Self(isNegative: true, argument: negativeArgument - positive)
  }

  /// The integer nearest to `value` from below, or `nil` when `value` is not
  /// finite or its floor leaves the CBOR integer range.
  init?(flooring value: Double) {
    guard value.isFinite else { return nil }
    let floor = value.rounded(.down)
    if floor >= 0 {
      guard floor < 18_446_744_073_709_551_616.0 else { return nil }
      self.init(isNegative: false, argument: UInt64(floor))
    } else {
      let magnitude = -floor
      if magnitude == 18_446_744_073_709_551_616.0 {
        self.init(isNegative: true, argument: UInt64.max)
      } else if magnitude < 18_446_744_073_709_551_616.0 {
        self.init(isNegative: true, argument: UInt64(magnitude) - 1)
      } else {
        return nil
      }
    }
  }

  /// The nearest `Double`. Exact up to 2^53.
  var doubleValue: Double {
    isNegative ? -1 - Double(argument) : Double(argument)
  }

  /// -1, 0, or 1 as the integer is below, equal to, or above `value`, compared
  /// exactly. `nil` when `value` is NaN.
  func compared(to value: Double) -> Int? {
    if value.isNaN { return nil }
    if value >= 18_446_744_073_709_551_616.0 { return -1 }
    if value < -18_446_744_073_709_551_616.0 { return 1 }
    guard let floor = IntegerValue(flooring: value) else { return nil }
    if self < floor { return -1 }
    if self > floor { return 1 }
    return value > value.rounded(.down) ? -1 : 0
  }

  var description: String {
    guard isNegative else { return String(argument) }
    if argument == UInt64.max { return "-18446744073709551616" }
    return "-\(argument + 1)"
  }
}

/// A CDDL value literal (`value` in the grammar).
enum Literal: Sendable, Hashable, CustomStringConvertible {
  case integer(IntegerValue)
  case float(Double)
  case text(String)
  case bytes(Data)

  /// Text compares by its UTF-8 bytes and floats by bit pattern, so the AST
  /// never merges literals that CDDL keeps apart.
  static func == (lhs: Self, rhs: Self) -> Bool {
    switch (lhs, rhs) {
    case (.integer(let left), .integer(let right)): left == right
    case (.float(let left), .float(let right)): left.bitPattern == right.bitPattern
    case (.text(let left), .text(let right)): left.utf8.elementsEqual(right.utf8)
    case (.bytes(let left), .bytes(let right)): left == right
    default: false
    }
  }

  func hash(into hasher: inout Hasher) {
    switch self {
    case .integer(let value):
      hasher.combine(0)
      hasher.combine(value)
    case .float(let value):
      hasher.combine(1)
      hasher.combine(value.bitPattern)
    case .text(let value):
      hasher.combine(2)
      hasher.combine(Array(value.utf8))
    case .bytes(let value):
      hasher.combine(3)
      hasher.combine(value)
    }
  }

  var description: String {
    switch self {
    case .integer(let value): value.description
    case .float(let value): value.description
    case .text(let value): Diagnostics.quoted(value)
    case .bytes(let value): Diagnostics.hex(value)
    }
  }
}

/// `type`: one or more alternatives separated by `/`.
struct TypeExpression: Sendable, Hashable, CustomStringConvertible {
  var choices: [Type1Expression]

  var description: String { choices.map(\.description).joined(separator: " / ") }
}

/// A range or control operator between two `type2`.
enum TypeOperator: Sendable, Hashable {
  /// `..` when `inclusive`, otherwise `...`.
  case range(inclusive: Bool)
  /// `.name`.
  case control(String)
}

struct TypeOperation: Sendable, Hashable {
  var kind: TypeOperator
  var controller: Type2Expression
}

/// `type1`: a `type2`, optionally joined to a second by a range or control
/// operator.
struct Type1Expression: Sendable, Hashable, CustomStringConvertible {
  var target: Type2Expression
  var operation: TypeOperation?
  var position: SourceOffset

  var description: String {
    guard let operation else { return target.description }
    switch operation.kind {
    case .range(let inclusive):
      return "\(target) \(inclusive ? ".." : "...") \(operation.controller)"
    case .control(let name):
      return "\(target) .\(name) \(operation.controller)"
    }
  }
}

/// `type2`.
indirect enum Type2Expression: Sendable, Hashable, CustomStringConvertible {
  case value(Literal)
  /// `typename [genericarg]`.
  case name(String, [Type1Expression])
  case parenthesized(TypeExpression)
  case map(GroupExpression)
  case array(GroupExpression)
  /// `~typename [genericarg]`.
  case unwrap(String, [Type1Expression])
  /// `&(group)`.
  case enumeration(GroupExpression)
  /// `&groupname [genericarg]`.
  case enumerationName(String, [Type1Expression])
  /// `#6.n(type)`, or `#6(type)` when the tag number is `nil`.
  case tag(UInt64?, TypeExpression)
  /// `#major` or `#major.information`.
  case major(UInt8, UInt64?)
  /// `#`.
  case any

  var description: String {
    switch self {
    case .value(let literal): literal.description
    case .name(let name, let arguments): name + Self.generic(arguments)
    case .parenthesized(let type): "(\(type))"
    case .map(let group): group.choices.allSatisfy(\.entries.isEmpty) ? "{}" : "{ \(group) }"
    case .array(let group): group.choices.allSatisfy(\.entries.isEmpty) ? "[]" : "[\(group)]"
    case .unwrap(let name, let arguments): "~" + name + Self.generic(arguments)
    case .enumeration(let group): "&(\(group))"
    case .enumerationName(let name, let arguments): "&" + name + Self.generic(arguments)
    case .tag(let number, let type): "#6\(number.map { ".\($0)" } ?? "")(\(type))"
    case .major(let major, let information): "#\(major)\(information.map { ".\($0)" } ?? "")"
    case .any: "#"
    }
  }

  private static func generic(_ arguments: [Type1Expression]) -> String {
    arguments.isEmpty ? "" : "<\(arguments.map(\.description).joined(separator: ", "))>"
  }
}

/// `group`: one or more alternatives separated by `//`.
struct GroupExpression: Sendable, Hashable, CustomStringConvertible {
  var choices: [GroupChoice]

  var description: String { choices.map(\.description).joined(separator: " // ") }

  /// The type when the group is exactly one entry that is a bare type: no
  /// occurrence, no member key. `(a)` in the grammar is both a parenthesized
  /// type and a one-entry group; this is how the parser tells.
  var singleType: TypeExpression? {
    guard choices.count == 1, let choice = choices.first, choice.entries.count == 1,
      let entry = choice.entries.first, entry.occurrence == nil,
      case .member(nil, let type) = entry.kind
    else { return nil }
    return type
  }
}

/// `grpchoice`: a sequence of entries.
struct GroupChoice: Sendable, Hashable, CustomStringConvertible {
  var entries: [GroupEntry]

  var description: String { entries.map(\.description).joined(separator: ", ") }
}

/// `occur`. A missing indicator means exactly once and is represented by
/// `nil` on the entry.
struct Occurrence: Sendable, Hashable, CustomStringConvertible {
  var minimum: UInt64
  /// `nil` is unbounded.
  var maximum: UInt64?

  var description: String {
    switch (minimum, maximum) {
    case (0, 1): "?"
    case (0, nil): "*"
    case (1, nil): "+"
    default: "\(minimum)*\(maximum.map(String.init) ?? "")"
    }
  }
}

/// `memberkey`. A bareword or value key written with `:` arrives here as a
/// value `type1` with `cut` set, because RFC 8610 section 3.5.4 defines `:`
/// to include the cut.
struct MemberKey: Sendable, Hashable {
  var type: Type1Expression
  var cut: Bool
}

/// `grpent`.
struct GroupEntry: Sendable, Hashable, CustomStringConvertible {
  enum Kind: Sendable, Hashable {
    /// `[memberkey] type`. Without a key the type may turn out to name a
    /// group, which only matching can tell.
    case member(MemberKey?, TypeExpression)
    /// `( group )`.
    case group(GroupExpression)
  }

  var occurrence: Occurrence?
  var kind: Kind
  var identifier: EntryIdentifier

  var description: String {
    let prefix = occurrence.map { "\($0) " } ?? ""
    switch kind {
    case .member(let key?, let type):
      return "\(prefix)\(key.type) \(key.cut ? "^ " : "")=> \(type)"
    case .member(nil, let type):
      return "\(prefix)\(type)"
    case .group(let group):
      return "\(prefix)(\(group))"
    }
  }
}

/// How a rule was introduced.
enum Assignment: Sendable, Hashable {
  /// `=`.
  case define
  /// `/=`.
  case typeChoice
  /// `//=`.
  case groupChoice
}

/// One `rule` as written, before rules of the same name are merged.
struct ParsedRule: Sendable {
  enum Body: Sendable, Hashable {
    case type(TypeExpression)
    case group(GroupEntry)
  }

  var name: String
  var parameters: [String]
  var assignment: Assignment
  var body: Body
  var position: Int
}

/// Short renderings of items and literals for messages.
enum Diagnostics {
  static func quoted(_ text: String, limit: Int = 48) -> String {
    var result = "\""
    var count = 0
    for scalar in text.unicodeScalars {
      if count == limit {
        result += "..."
        break
      }
      count += 1
      switch scalar {
      case "\"": result += "\\\""
      case "\\": result += "\\\\"
      case "\n": result += "\\n"
      case "\r": result += "\\r"
      case "\t": result += "\\t"
      default:
        if scalar.value < 0x20 || scalar.value == 0x7f {
          result += "\\u" + String(format: "%04x", scalar.value)
        } else {
          result.unicodeScalars.append(scalar)
        }
      }
    }
    return result + "\""
  }

  static func hex(_ data: Data, limit: Int = 16) -> String {
    let shown = data.prefix(limit).map { String(format: "%02x", $0) }.joined()
    return "h'\(shown)\(data.count > limit ? "..." : "")'"
  }

  /// `text` cut to `limit` characters, for quoting schema fragments.
  static func shortened(_ text: String, limit: Int = 96) -> String {
    text.count <= limit ? text : String(text.prefix(limit)) + "..."
  }

  /// One line that says what kind of item this is and, for scalars, its
  /// value. Never descends into containers.
  static func describe(_ item: CBORItem) -> String {
    switch item {
    case .unsigned, .negative:
      "integer \(IntegerValue(item)?.description ?? "?")"
    case .bytes(let data):
      "byte string \(hex(data)) (\(data.count) bytes)"
    case .text(let string):
      "text \(quoted(string))"
    case .array(let items):
      "an array of \(items.count) item\(items.count == 1 ? "" : "s")"
    case .map(let pairs):
      "a map of \(pairs.count) member\(pairs.count == 1 ? "" : "s")"
    case .tagged(let tag, _):
      "a tag \(tag) item"
    case .bool(let value):
      value ? "true" : "false"
    case .null:
      "null"
    case .undefined:
      "undefined"
    case .simple(let value):
      "simple(\(value))"
    case .float(let float):
      "float \(float.value) (float\(float.width.rawValue))"
    }
  }

  /// A map key as one path component.
  static func keyComponent(_ key: CBORItem) -> String {
    switch key {
    case .text(let string):
      string.replacingOccurrences(of: "~", with: "~0").replacingOccurrences(of: "/", with: "~1")
    case .unsigned, .negative:
      IntegerValue(key)?.description ?? "?"
    case .bytes(let data):
      hex(data)
    case .bool(let value):
      value ? "true" : "false"
    case .null:
      "null"
    case .undefined:
      "undefined"
    case .simple(let value):
      "simple(\(value))"
    case .float(let float):
      "\(float.value)"
    case .array(let items):
      "[array of \(items.count)]"
    case .map(let pairs):
      "{map of \(pairs.count)}"
    case .tagged(let tag, _):
      "\(tag)(...)"
    }
  }
}
