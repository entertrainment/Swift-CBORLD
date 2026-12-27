import Foundation

/// A recursive-descent parser for the ABNF in RFC 8610 Appendix B.
///
/// The grammar is ambiguous in two places a naive PEG reading backtracks
/// over: `(a)` is both a parenthesized type and a one-entry group, and a
/// group entry may or may not start with a member key. Both are resolved
/// here by parsing the common prefix once and deciding afterwards, so the
/// parser is linear in the input and cannot be driven into exponential
/// re-parsing by nested brackets.
struct Parser {
  /// Thrown at the byte offset where the input stopped making sense.
  struct Failure: Error {
    var offset: Int
    var message: String
  }

  /// Brackets, parentheses, and tags may nest this deep.
  static let maximumNesting = 256

  private let bytes: [UInt8]
  private var index = 0
  private var nesting = 0
  private var nextIdentifier: Int

  init(_ source: String, firstIdentifier: Int = 0) {
    bytes = Array(source.utf8)
    nextIdentifier = firstIdentifier
  }

  // MARK: - Characters

  private var atEnd: Bool { index >= bytes.count }

  private func peek(_ ahead: Int = 0) -> UInt8? {
    let position = index + ahead
    return position < bytes.count ? bytes[position] : nil
  }

  private func starts(with text: String) -> Bool {
    var position = index
    for byte in text.utf8 {
      guard position < bytes.count, bytes[position] == byte else { return false }
      position += 1
    }
    return true
  }

  private func failure(_ message: String, at offset: Int? = nil) -> Failure {
    Failure(offset: min(offset ?? index, bytes.count), message: message)
  }

  private mutating func expect(_ character: Character, _ what: String) throws {
    guard let byte = character.asciiValue, peek() == byte else {
      throw failure("Expected '\(character)' \(what).")
    }
    index += 1
  }

  private static func isAlpha(_ byte: UInt8) -> Bool {
    (0x41...0x5a).contains(byte) || (0x61...0x7a).contains(byte)
  }

  /// `EALPHA`.
  private static func isNameStart(_ byte: UInt8) -> Bool {
    isAlpha(byte) || byte == 0x40 || byte == 0x5f || byte == 0x24
  }

  private static func isDigit(_ byte: UInt8) -> Bool { (0x30...0x39).contains(byte) }

  private static func hexValue(_ byte: UInt8) -> UInt8? {
    switch byte {
    case 0x30...0x39: byte - 0x30
    case 0x41...0x46: byte - 0x41 + 10
    case 0x61...0x66: byte - 0x61 + 10
    default: nil
    }
  }

  /// `S`: spaces, line ends, and `;` comments. The grammar's `WS` has no
  /// tab, but files indented with tabs are common and a tab cannot mean
  /// anything else here, so it is taken as a space.
  private mutating func skipSpace() {
    while let byte = peek() {
      if byte == 0x20 || byte == 0x0a || byte == 0x0d || byte == 0x09 {
        index += 1
      } else if byte == 0x3b {
        while let next = peek(), next != 0x0a { index += 1 }
      } else {
        return
      }
    }
  }

  private mutating func enter() throws {
    nesting += 1
    guard nesting <= Self.maximumNesting else {
      throw failure("CDDL nesting exceeds the supported depth of \(Self.maximumNesting).")
    }
  }

  private mutating func leave() { nesting -= 1 }

  // MARK: - Rules

  /// `cddl = S 1*(rule S)`.
  mutating func parseRules() throws -> [ParsedRule] {
    skipSpace()
    guard !atEnd else {
      throw failure("A CDDL specification needs at least one rule.")
    }
    var rules: [ParsedRule] = []
    while !atEnd {
      rules.append(try parseRule())
      skipSpace()
    }
    return rules
  }

  private mutating func parseRule() throws -> ParsedRule {
    let start = index
    guard let first = peek(), Self.isNameStart(first) else {
      throw failure("Expected a rule name.")
    }
    let name = try parseIdentifier()
    var parameters: [String] = []
    if peek() == 0x3c {
      parameters = try parseGenericParameters()
    }
    skipSpace()
    let assignment: Assignment
    if starts(with: "//=") {
      index += 3
      assignment = .groupChoice
    } else if starts(with: "/=") {
      index += 2
      assignment = .typeChoice
    } else if peek() == 0x3d, peek(1) != 0x3e {
      index += 1
      assignment = .define
    } else {
      throw failure("Expected '=', '/=' or '//=' after the rule name '\(name)'.")
    }
    skipSpace()
    let body: ParsedRule.Body
    switch assignment {
    case .typeChoice:
      body = .type(try parseType())
    case .groupChoice:
      body = .group(try parseGroupEntry())
    case .define:
      let entry = try parseGroupEntry()
      if entry.occurrence == nil, case .member(nil, let type) = entry.kind {
        body = .type(type)
      } else {
        body = .group(entry)
      }
    }
    return ParsedRule(
      name: name, parameters: parameters, assignment: assignment, body: body, position: start)
  }

  /// `id = EALPHA *(*("-" / ".") (EALPHA / DIGIT))`.
  private mutating func parseIdentifier() throws -> String {
    guard let first = peek(), Self.isNameStart(first) else {
      throw failure("Expected a name.")
    }
    let start = index
    index += 1
    while true {
      var ahead = index
      while ahead < bytes.count, bytes[ahead] == 0x2d || bytes[ahead] == 0x2e { ahead += 1 }
      guard ahead < bytes.count, Self.isNameStart(bytes[ahead]) || Self.isDigit(bytes[ahead])
      else { break }
      index = ahead + 1
    }
    return String(decoding: bytes[start..<index], as: UTF8.self)
  }

  /// `genericparm = "<" S id S *("," S id S ) ">"`.
  private mutating func parseGenericParameters() throws -> [String] {
    index += 1
    var names: [String] = []
    while true {
      skipSpace()
      let position = index
      let name = try parseIdentifier()
      guard !names.contains(name) else {
        throw failure("Generic parameter '\(name)' is declared twice.", at: position)
      }
      names.append(name)
      skipSpace()
      if peek() == 0x2c {
        index += 1
        continue
      }
      try expect(">", "to close the generic parameters")
      return names
    }
  }

  /// `genericarg = "<" S type1 S *("," S type1 S ) ">"`.
  private mutating func parseGenericArguments() throws -> [Type1Expression] {
    try enter()
    defer { leave() }
    index += 1
    var arguments: [Type1Expression] = []
    while true {
      skipSpace()
      arguments.append(try parseType1())
      skipSpace()
      if peek() == 0x2c {
        index += 1
        continue
      }
      try expect(">", "to close the generic arguments")
      return arguments
    }
  }

  // MARK: - Types

  /// `type = type1 *(S "/" S type1)`.
  private mutating func parseType() throws -> TypeExpression {
    let first = try parseType1()
    return TypeExpression(choices: try parseMoreChoices(after: first))
  }

  private mutating func parseMoreChoices(after first: Type1Expression) throws -> [Type1Expression] {
    var choices = [first]
    while true {
      let saved = index
      skipSpace()
      guard peek() == 0x2f, peek(1) != 0x2f, peek(1) != 0x3d else {
        index = saved
        return choices
      }
      index += 1
      skipSpace()
      choices.append(try parseType1())
    }
  }

  /// `type1 = type2 [S (rangeop / ctlop) S type2]`. `target` is supplied
  /// when the caller has already parsed the first `type2`.
  private mutating func parseType1(
    target supplied: Type2Expression? = nil,
    position: Int? = nil
  ) throws -> Type1Expression {
    let start = position ?? index
    let target: Type2Expression
    if let supplied {
      target = supplied
    } else {
      target = try parseType2()
    }
    let saved = index
    skipSpace()
    let kind: TypeOperator
    if starts(with: "...") {
      index += 3
      kind = .range(inclusive: false)
    } else if starts(with: "..") {
      index += 2
      kind = .range(inclusive: true)
    } else if peek() == 0x2e, let next = peek(1), Self.isNameStart(next) {
      index += 1
      kind = .control(try parseIdentifier())
    } else {
      index = saved
      return Type1Expression(target: target, operation: nil, position: .init(offset: start))
    }
    skipSpace()
    let controller = try parseType2()
    return Type1Expression(
      target: target,
      operation: TypeOperation(kind: kind, controller: controller),
      position: .init(offset: start))
  }

  private mutating func parseType2() throws -> Type2Expression {
    try enter()
    defer { leave() }
    guard let byte = peek() else {
      throw failure("Expected a type but the input ends here.")
    }
    switch byte {
    case 0x22:
      return .value(.text(try parseText()))
    case 0x27:
      return .value(.bytes(try parseByteString(prefix: .none)))
    case 0x28:
      index += 1
      skipSpace()
      let type = try parseType()
      skipSpace()
      try expect(")", "to close the parenthesized type")
      return .parenthesized(type)
    case 0x7b:
      index += 1
      skipSpace()
      let group = try parseGroup()
      skipSpace()
      try expect("}", "to close the map")
      return .map(group)
    case 0x5b:
      index += 1
      skipSpace()
      let group = try parseGroup()
      skipSpace()
      try expect("]", "to close the array")
      return .array(group)
    case 0x7e:
      index += 1
      skipSpace()
      let name = try parseIdentifier()
      let arguments = peek() == 0x3c ? try parseGenericArguments() : []
      return .unwrap(name, arguments)
    case 0x26:
      index += 1
      skipSpace()
      if peek() == 0x28 {
        index += 1
        skipSpace()
        let group = try parseGroup()
        skipSpace()
        try expect(")", "to close the enumeration group")
        return .enumeration(group)
      }
      let name = try parseIdentifier()
      let arguments = peek() == 0x3c ? try parseGenericArguments() : []
      return .enumerationName(name, arguments)
    case 0x23:
      return try parseRepresentationType()
    case 0x2d, 0x30...0x39:
      return .value(try parseNumber())
    default:
      break
    }
    if byte == 0x68, peek(1) == 0x27 {
      index += 1
      return .value(.bytes(try parseByteString(prefix: .hex)))
    }
    if starts(with: "b64'") {
      index += 3
      return .value(.bytes(try parseByteString(prefix: .base64)))
    }
    guard Self.isNameStart(byte) else {
      throw failure("Expected a type.")
    }
    let name = try parseIdentifier()
    let arguments = peek() == 0x3c ? try parseGenericArguments() : []
    return .name(name, arguments)
  }

  /// `"#" "6" ["." uint] "(" S type S ")"`, `"#" DIGIT ["." uint]`, or `"#"`.
  private mutating func parseRepresentationType() throws -> Type2Expression {
    let start = index
    index += 1
    guard let digit = peek(), Self.isDigit(digit) else { return .any }
    let major = digit - 0x30
    guard major <= 7 else {
      throw failure("A CBOR major type is 0...7.", at: index)
    }
    index += 1
    if let next = peek(), Self.isDigit(next) {
      throw failure("A CBOR major type is a single digit 0...7.", at: start)
    }
    var information: UInt64?
    if peek() == 0x2e, let next = peek(1), Self.isDigit(next) {
      index += 1
      information = try parseUnsigned()
    }
    if major == 6, peek() == 0x28 {
      index += 1
      skipSpace()
      let type = try parseType()
      skipSpace()
      try expect(")", "to close the tagged type")
      return .tag(information, type)
    }
    if let information, major != 6 {
      // The argument of a tag is its number; everywhere else it is the five
      // bits of additional information, of which 28...31 never head an item
      // of major type 7.
      let limit: UInt64 = major == 7 ? 27 : 31
      guard information <= limit else {
        throw failure(
          "Additional information \(information) does not denote a data item of major type \(major).",
          at: start)
      }
    }
    return .major(major, information)
  }

  // MARK: - Groups

  /// `group = grpchoice *(S "//" S grpchoice)`.
  private mutating func parseGroup() throws -> GroupExpression {
    try enter()
    defer { leave() }
    var choices = [try parseGroupChoice()]
    while true {
      skipSpace()
      guard starts(with: "//"), !starts(with: "//=") else { break }
      index += 2
      skipSpace()
      choices.append(try parseGroupChoice())
    }
    return GroupExpression(choices: choices)
  }

  /// `grpchoice = *(grpent optcom)`.
  private mutating func parseGroupChoice() throws -> GroupChoice {
    var entries: [GroupEntry] = []
    while true {
      skipSpace()
      guard let byte = peek(), byte != 0x29, byte != 0x5d, byte != 0x7d, !starts(with: "//")
      else { break }
      entries.append(try parseGroupEntry())
      skipSpace()
      if peek() == 0x2c { index += 1 }
    }
    return GroupChoice(entries: entries)
  }

  private mutating func makeEntry(_ occurrence: Occurrence?, _ kind: GroupEntry.Kind)
    -> GroupEntry
  {
    defer { nextIdentifier += 1 }
    return GroupEntry(
      occurrence: occurrence, kind: kind, identifier: .init(value: nextIdentifier))
  }

  /// ```
  /// grpent = [occur S] [memberkey S] type
  ///        / [occur S] groupname [genericarg]
  ///        / [occur S] "(" S group S ")"
  /// ```
  private mutating func parseGroupEntry() throws -> GroupEntry {
    try enter()
    defer { leave() }
    let occurrence = try parseOccurrence()
    let start = index
    if peek() == 0x28 {
      // A group is a superset of a type here, so parse the group and look
      // at what came out.
      index += 1
      skipSpace()
      let group = try parseGroup()
      skipSpace()
      try expect(")", "to close the group")
      guard let type = group.singleType else {
        return makeEntry(occurrence, .group(group))
      }
      let first = try parseType1(target: .parenthesized(type), position: start)
      return try finishEntry(occurrence, first)
    }
    return try finishEntry(occurrence, try parseType1())
  }

  /// Decides, after the first `type1`, whether it was a member key.
  ///
  /// ```
  /// memberkey = type1 S ["^" S] "=>"
  ///           / bareword S ":"
  ///           / value S ":"
  /// ```
  private mutating func finishEntry(_ occurrence: Occurrence?, _ first: Type1Expression) throws
    -> GroupEntry
  {
    let saved = index
    skipSpace()
    if peek() == 0x5e {
      index += 1
      skipSpace()
      guard starts(with: "=>") else {
        throw failure("Expected '=>' after the cut '^'.")
      }
      index += 2
      skipSpace()
      return makeEntry(occurrence, .member(MemberKey(type: first, cut: true), try parseType()))
    }
    if starts(with: "=>") {
      index += 2
      skipSpace()
      return makeEntry(occurrence, .member(MemberKey(type: first, cut: false), try parseType()))
    }
    if peek() == 0x3a {
      var key = first
      switch (first.operation, first.target) {
      case (nil, .name(let name, let arguments)) where arguments.isEmpty:
        key.target = .value(.text(name))
      case (nil, .value):
        break
      default:
        throw failure(
          "Only a bareword or a value can be a member key before ':'; use '=>' for other key types."
        )
      }
      index += 1
      skipSpace()
      return makeEntry(occurrence, .member(MemberKey(type: key, cut: true), try parseType()))
    }
    index = saved
    let type = TypeExpression(choices: try parseMoreChoices(after: first))
    return makeEntry(occurrence, .member(nil, type))
  }

  /// Whether a group entry can begin with `byte`.
  private static func startsEntry(_ byte: UInt8) -> Bool {
    switch byte {
    case 0x3f, 0x2a, 0x2b, 0x2d, 0x22, 0x27, 0x28, 0x7b, 0x5b, 0x7e, 0x26, 0x23: true
    default: isNameStart(byte) || isDigit(byte)
    }
  }

  /// `occur = [uint] "*" [uint] / "+" / "?"`, followed by `S`.
  private mutating func parseOccurrence() throws -> Occurrence? {
    switch peek() {
    case 0x3f:
      index += 1
      skipSpace()
      return Occurrence(minimum: 0, maximum: 1)
    case 0x2b:
      index += 1
      skipSpace()
      return Occurrence(minimum: 1, maximum: nil)
    default:
      break
    }
    var minimum: UInt64 = 0
    let start = index
    if let byte = peek(), Self.isDigit(byte) {
      // `2*3 a` is an occurrence; `2` on its own is a value.
      guard let lower = try? parseUnsigned(), peek() == 0x2a else {
        index = start
        return nil
      }
      minimum = lower
    }
    guard peek() == 0x2a else {
      index = start
      return nil
    }
    index += 1
    var maximum: UInt64?
    if let byte = peek(), Self.isDigit(byte) {
      // `*3 a` bounds the repetition, but in `[* 3]` written as `[*3]` the 3
      // is the entry itself. It is the bound only when an entry follows.
      let beforeBound = index
      let bound = try parseUnsigned()
      let afterBound = index
      skipSpace()
      if let next = peek(), Self.startsEntry(next), !starts(with: "//") {
        maximum = bound
        index = afterBound
      } else {
        index = beforeBound
      }
    }
    skipSpace()
    return Occurrence(minimum: minimum, maximum: maximum)
  }

  // MARK: - Numbers

  /// A magnitude up to 2^64, which a negative literal can reach.
  private struct Magnitude {
    var overflowBit = false
    var low: UInt64 = 0

    /// `self * radix + digit`, or `nil` beyond 2^64.
    func appending(_ digit: UInt8, radix: UInt64) -> Magnitude? {
      guard !overflowBit else { return nil }
      let product = low.multipliedFullWidth(by: radix)
      let (sum, carry) = product.low.addingReportingOverflow(UInt64(digit))
      let high = product.high + (carry ? 1 : 0)
      if high == 0 { return Magnitude(overflowBit: false, low: sum) }
      if high == 1, sum == 0 { return Magnitude(overflowBit: true, low: 0) }
      return nil
    }
  }

  /// The digits of `uint` in the given radix, after any prefix.
  private mutating func parseDigits(radix: UInt64, what: String) throws -> Magnitude {
    let start = index
    var magnitude = Magnitude()
    while let byte = peek(), let digit = Self.hexValue(byte), UInt64(digit) < radix {
      guard let next = magnitude.appending(digit, radix: radix) else {
        throw failure("The integer is outside the CBOR range -2^64...2^64-1.", at: start)
      }
      magnitude = next
      index += 1
    }
    guard index > start else {
      throw failure("Expected \(what).")
    }
    return magnitude
  }

  /// `uint = DIGIT1 *DIGIT / "0x" 1*HEXDIG / "0b" 1*BINDIG / "0"`.
  private mutating func parseMagnitude() throws -> Magnitude {
    if peek() == 0x30, peek(1) == 0x78 || peek(1) == 0x58 {
      index += 2
      return try parseDigits(radix: 16, what: "hexadecimal digits after '0x'")
    }
    if peek() == 0x30, peek(1) == 0x62 || peek(1) == 0x42 {
      index += 2
      return try parseDigits(radix: 2, what: "binary digits after '0b'")
    }
    let start = index
    if peek() == 0x30, let next = peek(1), Self.isDigit(next) {
      throw failure("A decimal integer must not have a leading zero.", at: start)
    }
    return try parseDigits(radix: 10, what: "a number")
  }

  private mutating func parseUnsigned() throws -> UInt64 {
    let start = index
    let magnitude = try parseMagnitude()
    guard !magnitude.overflowBit else {
      throw failure("The unsigned integer exceeds 2^64-1.", at: start)
    }
    return magnitude.low
  }

  /// ```
  /// number = hexfloat / (int ["." fraction] ["e" exponent ])
  /// hexfloat = ["-"] "0x" 1*HEXDIG ["." 1*HEXDIG] "p" exponent
  /// ```
  private mutating func parseNumber() throws -> Literal {
    let start = index
    let negative = peek() == 0x2d
    if negative { index += 1 }
    guard let first = peek(), Self.isDigit(first) else {
      throw failure("Expected a digit after '-'.")
    }
    let isHexadecimal = first == 0x30 && (peek(1) == 0x78 || peek(1) == 0x58)
    let isBinary = first == 0x30 && (peek(1) == 0x62 || peek(1) == 0x42)
    let magnitudeStart = index
    if !isHexadecimal, !isBinary, let end = decimalFloatEnd(from: index) {
      // Decided before reading the digits as an integer, so a float whose
      // integer part exceeds 64 bits is still a float.
      let text = String(decoding: bytes[start..<end], as: UTF8.self)
      if first == 0x30, let next = peek(1), Self.isDigit(next) {
        throw failure("A decimal number must not have a leading zero.", at: magnitudeStart)
      }
      guard let value = Double(text) else {
        throw failure("'\(text)' is not a floating-point literal.", at: start)
      }
      index = end
      return .float(value)
    }
    let magnitude = try parseMagnitude()

    var isFloat = false
    if isHexadecimal {
      // A fraction or exponent makes it a hexfloat, but only with the `p`:
      // `0x1..0x5` is a range and `0x1.a` is not a number at all.
      var ahead = index
      if ahead < bytes.count, bytes[ahead] == 0x2e, ahead + 1 < bytes.count,
        Self.hexValue(bytes[ahead + 1]) != nil
      {
        ahead += 1
        while ahead < bytes.count, Self.hexValue(bytes[ahead]) != nil { ahead += 1 }
      }
      if ahead < bytes.count, bytes[ahead] == 0x70 || bytes[ahead] == 0x50,
        let end = exponentEnd(from: ahead + 1)
      {
        index = end
        isFloat = true
      }
    }

    if isFloat {
      let text = String(decoding: bytes[start..<index], as: UTF8.self)
      guard let value = Double(text) else {
        throw failure("'\(text)' is not a floating-point literal.", at: start)
      }
      return .float(value)
    }
    if negative {
      if magnitude.overflowBit { return .integer(.init(isNegative: true, argument: .max)) }
      if magnitude.low == 0 { return .integer(.init(0)) }
      return .integer(.init(isNegative: true, argument: magnitude.low - 1))
    }
    guard !magnitude.overflowBit else {
      throw failure("The integer exceeds 2^64-1.", at: magnitudeStart)
    }
    return .integer(.init(magnitude.low))
  }

  /// The offset after a decimal literal that has a fraction, an exponent, or
  /// both, starting at its first digit; `nil` when the literal is an integer.
  private func decimalFloatEnd(from offset: Int) -> Int? {
    var position = offset
    while position < bytes.count, Self.isDigit(bytes[position]) { position += 1 }
    var isFloat = false
    if position + 1 < bytes.count, bytes[position] == 0x2e, Self.isDigit(bytes[position + 1]) {
      position += 1
      while position < bytes.count, Self.isDigit(bytes[position]) { position += 1 }
      isFloat = true
    }
    if position < bytes.count, bytes[position] == 0x65 || bytes[position] == 0x45,
      let end = exponentEnd(from: position + 1)
    {
      position = end
      isFloat = true
    }
    return isFloat ? position : nil
  }

  /// The offset after `exponent = ["+"/"-"] 1*DIGIT` starting at `offset`,
  /// or `nil` when no exponent is there.
  private func exponentEnd(from offset: Int) -> Int? {
    var position = offset
    if position < bytes.count, bytes[position] == 0x2b || bytes[position] == 0x2d {
      position += 1
    }
    let digits = position
    while position < bytes.count, Self.isDigit(bytes[position]) { position += 1 }
    return position > digits ? position : nil
  }

  // MARK: - Strings

  /// `text = %x22 *SCHAR %x22`, with the escapes of RFC 8259 section 7.
  private mutating func parseText() throws -> String {
    let start = index
    index += 1
    var content: [UInt8] = []
    while true {
      guard let byte = peek() else {
        throw failure("The text string is not closed.", at: start)
      }
      switch byte {
      case 0x22:
        index += 1
        return String(decoding: content, as: UTF8.self)
      case 0x5c:
        try parseEscape(into: &content, quote: 0x22)
      case 0x00...0x1f, 0x7f:
        throw failure("A control character in a text string must be written as an escape.")
      default:
        content.append(byte)
        index += 1
      }
    }
  }

  /// One `\` escape. `quote` is the delimiter of the enclosing literal.
  private mutating func parseEscape(into content: inout [UInt8], quote: UInt8) throws {
    let start = index
    index += 1
    guard let byte = peek() else {
      throw failure("The escape is cut off.", at: start)
    }
    index += 1
    switch byte {
    case 0x22, 0x5c, 0x2f: content.append(byte)
    case 0x27 where quote == 0x27: content.append(byte)
    case 0x62: content.append(0x08)
    case 0x66: content.append(0x0c)
    case 0x6e: content.append(0x0a)
    case 0x72: content.append(0x0d)
    case 0x74: content.append(0x09)
    case 0x75:
      var value = try parseHexQuad(at: start)
      if (0xd800...0xdbff).contains(value) {
        guard peek() == 0x5c, peek(1) == 0x75 else {
          throw failure("A high surrogate escape must be followed by a low surrogate.", at: start)
        }
        index += 2
        let low = try parseHexQuad(at: start)
        guard (0xdc00...0xdfff).contains(low) else {
          throw failure("A high surrogate escape must be followed by a low surrogate.", at: start)
        }
        value = 0x10000 + ((value - 0xd800) << 10) + (low - 0xdc00)
      }
      guard let scalar = Unicode.Scalar(value) else {
        throw failure("The escape does not name a Unicode scalar value.", at: start)
      }
      content.append(contentsOf: Array(String(Character(scalar)).utf8))
    default:
      throw failure("Unknown escape in a string literal.", at: start)
    }
  }

  private mutating func parseHexQuad(at start: Int) throws -> UInt32 {
    var value: UInt32 = 0
    for _ in 0..<4 {
      guard let byte = peek(), let digit = Self.hexValue(byte) else {
        throw failure("A \\u escape needs four hexadecimal digits.", at: start)
      }
      value = value << 4 | UInt32(digit)
      index += 1
    }
    return value
  }

  private enum BytePrefix {
    case none, hex, base64
  }

  /// `bytes = [bsqual] %x27 *BCHAR %x27`, positioned at the opening quote.
  private mutating func parseByteString(prefix: BytePrefix) throws -> Data {
    let start = index
    index += 1
    var content: [UInt8] = []
    while true {
      guard let byte = peek() else {
        throw failure("The byte string is not closed.", at: start)
      }
      if byte == 0x27 {
        index += 1
        break
      }
      switch prefix {
      case .none:
        if byte == 0x5c {
          try parseEscape(into: &content, quote: 0x27)
        } else if byte < 0x20, byte != 0x0a, byte != 0x0d {
          throw failure("A control character in a byte string must be written as an escape.")
        } else {
          content.append(byte)
          index += 1
        }
      case .hex, .base64:
        // Whitespace and comments inside a prefixed string are ignored
        // (RFC 8610 section 3.1).
        if byte == 0x20 || byte == 0x0a || byte == 0x0d {
          index += 1
        } else if byte == 0x3b {
          while let next = peek(), next != 0x0a, next != 0x27 { index += 1 }
        } else {
          content.append(byte)
          index += 1
        }
      }
    }
    switch prefix {
    case .none:
      return Data(content)
    case .hex:
      guard content.count % 2 == 0 else {
        throw failure("A hexadecimal byte string needs an even number of digits.", at: start)
      }
      var data = Data(capacity: content.count / 2)
      var position = 0
      while position < content.count {
        guard let high = Self.hexValue(content[position]),
          let low = Self.hexValue(content[position + 1])
        else {
          throw failure("A hexadecimal byte string may hold only hexadecimal digits.", at: start)
        }
        data.append(high << 4 | low)
        position += 2
      }
      return data
    case .base64:
      guard let data = Self.decodeBase64(content) else {
        throw failure("The byte string is not valid base64 or base64url.", at: start)
      }
      return data
    }
  }

  /// Decodes RFC 4648 section 4 or section 5 text, with or without padding.
  private static func decodeBase64(_ characters: [UInt8]) -> Data? {
    var body = characters[...]
    var padding = 0
    while body.last == 0x3d, padding < 2 {
      body.removeLast()
      padding += 1
    }
    guard body.count % 4 != 1, padding == 0 || (body.count + padding) % 4 == 0 else { return nil }
    var data = Data(capacity: body.count * 3 / 4)
    var accumulator: UInt32 = 0
    var bits = 0
    for byte in body {
      let value: UInt32
      switch byte {
      case 0x41...0x5a: value = UInt32(byte - 0x41)
      case 0x61...0x7a: value = UInt32(byte - 0x61) + 26
      case 0x30...0x39: value = UInt32(byte - 0x30) + 52
      case 0x2b, 0x2d: value = 62
      case 0x2f, 0x5f: value = 63
      default: return nil
      }
      accumulator = accumulator << 6 | value
      bits += 6
      if bits >= 8 {
        bits -= 8
        data.append(UInt8(truncatingIfNeeded: accumulator >> UInt32(bits)))
      }
    }
    // Leftover bits must be zero, as the canonical encoding requires.
    guard accumulator & ((1 << UInt32(bits)) - 1) == 0 else { return nil }
    return data
  }
}

extension Parser {
  /// The 1-based line and column of a UTF-8 byte offset in `source`. The
  /// column counts Unicode scalars.
  static func location(of offset: Int, in source: String) -> (line: Int, column: Int) {
    var line = 1
    var column = 1
    var position = 0
    for scalar in source.unicodeScalars {
      guard position < offset else { break }
      position += UTF8.width(scalar)
      if scalar == "\n" {
        line += 1
        column = 1
      } else {
        column += 1
      }
    }
    return (line, column)
  }
}
