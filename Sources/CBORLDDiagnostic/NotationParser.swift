import CBORLD
import Foundation

/// A recursive-descent parser for diagnostic notation over the text's UTF-8
/// bytes. Recursion is bounded by `limits.maximumNestingDepth`.
struct NotationParser {
  /// The most digits an integer literal may have. A folded bignum needs at
  /// most 617.
  private static let maximumIntegerDigits = 1_024

  private let bytes: [UInt8]
  private let limits: CBORLDDecodingLimits
  private var index = 0

  init(text: String, limits: CBORLDDecodingLimits) throws {
    bytes = Array(text.utf8)
    self.limits = limits
    guard limits.maximumInputBytes >= 0, limits.maximumNestingDepth >= 0,
      limits.maximumContainerItems >= 0
    else {
      throw error("Parsing limits must not be negative.", at: 0, code: .resourceLimit)
    }
    guard bytes.count <= limits.maximumInputBytes else {
      throw error(
        "Diagnostic notation is \(bytes.count) bytes of UTF-8; the configured limit is \(limits.maximumInputBytes).",
        at: 0, code: .resourceLimit)
    }
  }

  // MARK: Errors

  private func error(
    _ message: String,
    at offset: Int? = nil,
    code: CBORLDErrorCode = .invalidInput
  ) -> CBORDiagnostic.ParseError {
    let position = min(max(0, offset ?? index), bytes.count)
    var line = 1
    var lineStart = 0
    for offset in 0..<position where bytes[offset] == 0x0a {
      line += 1
      lineStart = offset + 1
    }
    let column = String(decoding: bytes[lineStart..<position], as: UTF8.self).count + 1
    return .init(code: code, message: message, line: line, column: column, utf8Offset: position)
  }

  // MARK: Characters

  private var peek: UInt8? { index < bytes.count ? bytes[index] : nil }

  private static func isDigit(_ byte: UInt8?) -> Bool {
    guard let byte else { return false }
    return byte >= 0x30 && byte <= 0x39
  }

  private static func isLetter(_ byte: UInt8) -> Bool {
    (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a)
  }

  private static func hexValue(_ byte: UInt8) -> UInt8? {
    switch byte {
    case 0x30...0x39: byte - 0x30
    case 0x41...0x46: byte - 0x41 + 10
    case 0x61...0x66: byte - 0x61 + 10
    default: nil
    }
  }

  private static func isWhitespace(_ byte: UInt8) -> Bool {
    byte == 0x20 || byte == 0x09 || byte == 0x0a || byte == 0x0d
  }

  /// Skips whitespace, `/ comments /`, and `#` comments to the end of line.
  private mutating func skipTrivia() throws {
    while let byte = peek {
      if Self.isWhitespace(byte) {
        index += 1
      } else if byte == UInt8(ascii: "/") {
        let start = index
        index += 1
        while let inner = peek, inner != UInt8(ascii: "/") { index += 1 }
        guard peek != nil else { throw error("Unterminated comment.", at: start) }
        index += 1
      } else if byte == UInt8(ascii: "#") {
        while let inner = peek, inner != 0x0a { index += 1 }
      } else {
        return
      }
    }
  }

  private mutating func expect(_ character: Character, _ message: String) throws {
    guard let ascii = character.asciiValue, peek == ascii else { throw error(message) }
    index += 1
  }

  /// Consumes an encoding indicator, `_` and any letters, digits, and
  /// underscores after it (RFC 8949 section 8.1), and returns what followed
  /// the first underscore. `nil` when there is no indicator.
  private mutating func encodingIndicator() -> String? {
    guard peek == UInt8(ascii: "_") else { return nil }
    index += 1
    let start = index
    while let byte = peek,
      Self.isLetter(byte) || Self.isDigit(byte) || byte == UInt8(ascii: "_")
    {
      index += 1
    }
    return String(decoding: bytes[start..<index], as: UTF8.self)
  }

  // MARK: Documents

  mutating func document() throws -> CBORItem {
    let item = try item(depth: 0)
    try skipTrivia()
    guard index == bytes.count else { throw error("Unexpected text after the data item.") }
    return item
  }

  mutating func sequence() throws -> [CBORItem] {
    var items: [CBORItem] = []
    while true {
      try skipTrivia()
      guard index < bytes.count else { return items }
      guard items.count < limits.maximumContainerItems else {
        throw error(
          "Sequence exceeds the configured limit of \(limits.maximumContainerItems) items.",
          code: .resourceLimit)
      }
      items.append(try item(depth: 0))
      try skipTrivia()
      if peek == UInt8(ascii: ",") { index += 1 }
    }
  }

  // MARK: Items

  private mutating func item(depth: Int) throws -> CBORItem {
    guard depth <= limits.maximumNestingDepth else {
      throw error(
        "Nesting exceeds the configured depth of \(limits.maximumNestingDepth).",
        code: .resourceLimit)
    }
    try skipTrivia()
    guard let byte = peek else { throw error("Expected a data item.") }
    switch byte {
    case UInt8(ascii: "["):
      return try array(depth: depth)
    case UInt8(ascii: "{"):
      return try map(depth: depth)
    case UInt8(ascii: "("):
      return try chunkedString(depth: depth)
    case UInt8(ascii: "\""):
      let start = index
      index += 1
      let content = try quoted(terminator: byte, start: start)
      _ = encodingIndicator()
      return .text(String(decoding: content, as: UTF8.self))
    case UInt8(ascii: "'"):
      let start = index
      index += 1
      let content = try quoted(terminator: byte, start: start)
      _ = encodingIndicator()
      return .bytes(Data(content))
    case UInt8(ascii: "-"), 0x30...0x39:
      return try number(depth: depth)
    default:
      return try word()
    }
  }

  private mutating func array(depth: Int) throws -> CBORItem {
    let start = index
    index += 1
    _ = encodingIndicator()
    var items: [CBORItem] = []
    var expectsItem = true
    while true {
      try skipTrivia()
      guard let byte = peek else { throw error("Unterminated array.", at: start) }
      if byte == UInt8(ascii: "]") {
        index += 1
        return .array(items)
      }
      guard expectsItem else { throw error("Expected ',' or ']'.") }
      guard items.count < limits.maximumContainerItems else {
        throw error(
          "Array exceeds the configured limit of \(limits.maximumContainerItems) items.",
          code: .resourceLimit)
      }
      items.append(try item(depth: depth + 1))
      try skipTrivia()
      expectsItem = peek == UInt8(ascii: ",")
      if expectsItem { index += 1 }
    }
  }

  private mutating func map(depth: Int) throws -> CBORItem {
    let start = index
    index += 1
    _ = encodingIndicator()
    var pairs: [CBORItemPair] = []
    var seen: Set<Data> = []
    var expectsEntry = true
    while true {
      try skipTrivia()
      guard let byte = peek else { throw error("Unterminated map.", at: start) }
      if byte == UInt8(ascii: "}") {
        index += 1
        return .map(pairs)
      }
      guard expectsEntry else { throw error("Expected ',' or '}'.") }
      guard pairs.count < limits.maximumContainerItems else {
        throw error(
          "Map exceeds the configured limit of \(limits.maximumContainerItems) entries.",
          code: .resourceLimit)
      }
      let keyStart = index
      let key = try item(depth: depth + 1)
      if limits.rejectDuplicateMapKeys {
        guard let encoded = try? key.encoded(.deterministic), seen.insert(encoded).inserted else {
          throw error("Duplicate map key.", at: keyStart)
        }
      }
      try skipTrivia()
      try expect(":", "Expected ':' after the map key.")
      pairs.append(CBORItemPair(key: key, value: try item(depth: depth + 1)))
      try skipTrivia()
      expectsEntry = peek == UInt8(ascii: ",")
      if expectsEntry { index += 1 }
    }
  }

  /// `(_ "a", "b")` or `(_ h'01', h'02')`: the chunks of an
  /// indefinite-length string, joined.
  private mutating func chunkedString(depth: Int) throws -> CBORItem {
    let start = index
    index += 1
    guard encodingIndicator() != nil else {
      throw error("Expected '_' after '(' to begin the chunks of an indefinite-length string.")
    }
    var text: String?
    var data: Data?
    var expectsChunk = true
    while true {
      try skipTrivia()
      guard let byte = peek else { throw error("Unterminated chunk list.", at: start) }
      if byte == UInt8(ascii: ")") {
        index += 1
        break
      }
      guard expectsChunk else { throw error("Expected ',' or ')'.") }
      let chunkStart = index
      // Only string literals can start with these, so chunks cannot nest.
      guard
        byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "'") || byte == UInt8(ascii: "h")
          || byte == UInt8(ascii: "b")
      else { throw error("A chunk must be a text string or a byte string.") }
      switch try item(depth: depth) {
      case .text(let chunk) where data == nil:
        text = (text ?? "") + chunk
      case .bytes(let chunk) where text == nil:
        data = (data ?? Data()) + chunk
      default:
        throw error("All chunks of a string must be of the same type.", at: chunkStart)
      }
      try skipTrivia()
      expectsChunk = peek == UInt8(ascii: ",")
      if expectsChunk { index += 1 }
    }
    if let text { return .text(text) }
    if let data { return .bytes(data) }
    throw error(
      "'(_ )' does not say which kind of string it is; write ''_ or \"\"_.", at: start)
  }

  // MARK: Numbers

  /// An integer, a float, `-Infinity`, or a tag, which begins with its
  /// number.
  private mutating func number(depth: Int) throws -> CBORItem {
    let start = index
    let isNegative = peek == UInt8(ascii: "-")
    if isNegative {
      index += 1
      if peek == UInt8(ascii: "I") {
        let wordStart = index
        guard identifier() == "Infinity" else {
          throw error("Expected a number or 'Infinity' after '-'.", at: wordStart)
        }
        return try float(-.infinity, at: start)
      }
    }
    guard Self.isDigit(peek) else { throw error("Expected a digit.") }

    var magnitude = BigMagnitude()
    let digitsStart = index
    if peek == UInt8(ascii: "0"), index + 1 < bytes.count,
      bytes[index + 1] == UInt8(ascii: "x") || bytes[index + 1] == UInt8(ascii: "X")
    {
      index += 2
      let hexStart = index
      while let byte = peek, let value = Self.hexValue(byte) {
        guard index - hexStart < Self.maximumIntegerDigits else { throw tooManyDigits(at: start) }
        magnitude.multiply(by: 16, adding: UInt32(value))
        index += 1
      }
      guard index > hexStart else { throw error("Expected a hexadecimal digit.") }
    } else {
      while Self.isDigit(peek) { index += 1 }
      let digitsEnd = index
      var isFloat = false
      if peek == UInt8(ascii: ".") {
        index += 1
        guard Self.isDigit(peek) else { throw error("Expected a digit after the decimal point.") }
        while Self.isDigit(peek) { index += 1 }
        isFloat = true
      }
      if peek == UInt8(ascii: "e") || peek == UInt8(ascii: "E") {
        index += 1
        if peek == UInt8(ascii: "+") || peek == UInt8(ascii: "-") { index += 1 }
        guard Self.isDigit(peek) else { throw error("Expected a digit in the exponent.") }
        while Self.isDigit(peek) { index += 1 }
        isFloat = true
      }
      if isFloat {
        guard let value = Double(String(decoding: bytes[start..<index], as: UTF8.self)),
          value.isFinite
        else { throw error("Floating-point number is out of range.", at: start) }
        return try float(value, at: start)
      }
      guard digitsEnd - digitsStart <= Self.maximumIntegerDigits else {
        throw tooManyDigits(at: start)
      }
      for digit in bytes[digitsStart..<digitsEnd] {
        magnitude.multiply(by: 10, adding: UInt32(digit - 0x30))
      }
    }

    _ = encodingIndicator()
    if peek == UInt8(ascii: "(") {
      guard !isNegative, let tag = magnitude.uint64 else {
        throw error("A tag number must be an unsigned integer below 2^64.", at: start)
      }
      index += 1
      let content = try item(depth: depth + 1)
      try skipTrivia()
      try expect(")", "Expected ')' after the tag content.")
      return .tagged(tag, content)
    }

    if !isNegative || magnitude.isZero {
      if let value = magnitude.uint64 { return .unsigned(value) }
      return .tagged(2, .bytes(magnitude.bigEndianBytes))
    }
    // The integer -m is stored as m - 1.
    magnitude.subtractOne()
    if let argument = magnitude.uint64 { return .negative(argument) }
    return .tagged(3, .bytes(magnitude.bigEndianBytes))
  }

  private func tooManyDigits(at start: Int) -> CBORDiagnostic.ParseError {
    error(
      "Integer has more than \(Self.maximumIntegerDigits) digits.", at: start,
      code: .resourceLimit)
  }

  /// A float in the width its encoding indicator names, or in its preferred
  /// width without one.
  private mutating func float(_ value: Double, at start: Int) throws -> CBORItem {
    let indicatorStart = index
    guard let indicator = encodingIndicator() else { return .float(CBORFloat(value)) }
    let float: CBORFloat?
    switch indicator {
    case "1":
      if value.isNaN {
        float = CBORFloat(bits: 0x7e00, width: .half)
      } else {
        let preferred = CBORFloat(value)
        float = preferred.width == .half ? preferred : nil
      }
    case "2":
      if value.isNaN {
        float = CBORFloat(bits: 0x7fc0_0000, width: .single)
      } else {
        let single = Float(value)
        float =
          Double(single).bitPattern == value.bitPattern
          ? CBORFloat(bits: UInt64(single.bitPattern), width: .single) : nil
      }
    case "3":
      float = CBORFloat(
        bits: value.isNaN ? 0x7ff8_0000_0000_0000 : value.bitPattern, width: .double)
    default:
      throw error(
        "Unknown float width '_\(indicator)'; expected _1 (half), _2 (single), or _3 (double).",
        at: indicatorStart)
    }
    guard let float else {
      throw error(
        "The number has no exact \(indicator == "1" ? "half" : "single")-precision encoding.",
        at: start)
    }
    return .float(float)
  }

  // MARK: Words

  /// Consumes letters and digits.
  private mutating func identifier() -> String {
    let start = index
    while let byte = peek, Self.isLetter(byte) || Self.isDigit(byte) { index += 1 }
    return String(decoding: bytes[start..<index], as: UTF8.self)
  }

  /// A keyword, `simple(n)`, or a prefixed byte string.
  private mutating func word() throws -> CBORItem {
    let start = index
    let word = identifier()
    let quoteFollows = peek == UInt8(ascii: "'")
    switch word {
    case "true":
      _ = encodingIndicator()
      return .bool(true)
    case "false":
      _ = encodingIndicator()
      return .bool(false)
    case "null":
      _ = encodingIndicator()
      return .null
    case "undefined":
      _ = encodingIndicator()
      return .undefined
    case "NaN":
      return try float(.nan, at: start)
    case "Infinity":
      return try float(.infinity, at: start)
    case "simple":
      return try simple(at: start)
    case "h" where quoteFollows:
      index += 1
      let content = try base16(start: start)
      _ = encodingIndicator()
      return .bytes(content)
    case "b64" where quoteFollows:
      index += 1
      let content = try base64(start: start)
      _ = encodingIndicator()
      return .bytes(content)
    case "b32" where quoteFollows, "h32" where quoteFollows:
      throw error("Base32 byte strings are not supported; use h'..' or b64'..'.", at: start)
    case "":
      throw error("Expected a data item.", at: start)
    default:
      throw error("Unknown identifier '\(word)'.", at: start)
    }
  }

  private mutating func simple(at start: Int) throws -> CBORItem {
    try expect("(", "Expected '(' after 'simple'.")
    try skipTrivia()
    let digitsStart = index
    while Self.isDigit(peek) { index += 1 }
    guard index > digitsStart,
      let value = UInt8(String(decoding: bytes[digitsStart..<index], as: UTF8.self))
    else { throw error("A simple value must be a number from 0 to 255.", at: digitsStart) }
    try skipTrivia()
    try expect(")", "Expected ')' after the simple value.")
    switch value {
    case 20: return .bool(false)
    case 21: return .bool(true)
    case 22: return .null
    case 23: return .undefined
    case 24...31:
      throw error("Simple value \(value) is reserved and has no encoding.", at: digitsStart)
    default: return .simple(value)
    }
  }

  // MARK: Strings

  /// The UTF-8 content of a quoted string, read from just after its opening
  /// quote, with JSON escapes resolved.
  private mutating func quoted(terminator: UInt8, start: Int) throws -> [UInt8] {
    var output: [UInt8] = []
    while true {
      guard let byte = peek else { throw error("Unterminated string.", at: start) }
      index += 1
      if byte == terminator { return output }
      guard byte == UInt8(ascii: "\\") else {
        output.append(byte)
        continue
      }
      let escapeStart = index - 1
      guard let escape = peek else { throw error("Unterminated string.", at: start) }
      index += 1
      switch escape {
      case UInt8(ascii: "\""), UInt8(ascii: "'"), UInt8(ascii: "\\"), UInt8(ascii: "/"):
        output.append(escape)
      case UInt8(ascii: "b"): output.append(0x08)
      case UInt8(ascii: "f"): output.append(0x0c)
      case UInt8(ascii: "n"): output.append(0x0a)
      case UInt8(ascii: "r"): output.append(0x0d)
      case UInt8(ascii: "t"): output.append(0x09)
      case UInt8(ascii: "u"):
        let unit = try utf16Unit(escapeStart: escapeStart)
        var value = unit
        if unit >= 0xd800 && unit <= 0xdbff {
          guard peek == UInt8(ascii: "\\"), index + 1 < bytes.count,
            bytes[index + 1] == UInt8(ascii: "u")
          else {
            throw error(
              "A high surrogate escape must be followed by a low surrogate escape.",
              at: escapeStart)
          }
          index += 2
          let low = try utf16Unit(escapeStart: escapeStart)
          guard low >= 0xdc00 && low <= 0xdfff else {
            throw error(
              "A high surrogate escape must be followed by a low surrogate escape.",
              at: escapeStart)
          }
          value = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
        }
        guard let scalar = Unicode.Scalar(value) else {
          throw error("Unpaired low surrogate escape.", at: escapeStart)
        }
        UTF8.encode(scalar) { output.append($0) }
      default:
        throw error("Unknown escape sequence.", at: escapeStart)
      }
    }
  }

  /// The four hexadecimal digits of a `\u` escape.
  private mutating func utf16Unit(escapeStart: Int) throws -> UInt32 {
    var unit: UInt32 = 0
    for _ in 0..<4 {
      guard let byte = peek, let value = Self.hexValue(byte) else {
        throw error("A \\u escape needs four hexadecimal digits.", at: escapeStart)
      }
      unit = unit << 4 | UInt32(value)
      index += 1
    }
    return unit
  }

  /// The content of `h'..'`, read from just after its opening quote.
  /// Whitespace between digits is ignored.
  private mutating func base16(start: Int) throws -> Data {
    var output = Data()
    var high: UInt8?
    while true {
      guard let byte = peek else { throw error("Unterminated byte string.", at: start) }
      if byte == UInt8(ascii: "'") {
        guard high == nil else {
          throw error("A hex byte string needs an even number of digits.")
        }
        index += 1
        return output
      }
      if !Self.isWhitespace(byte) {
        guard let value = Self.hexValue(byte) else {
          throw error("Expected a hexadecimal digit in the byte string.")
        }
        if let first = high {
          output.append(first << 4 | value)
          high = nil
        } else {
          high = value
        }
      }
      index += 1
    }
  }

  private static func base64Value(_ byte: UInt8) -> UInt32? {
    switch byte {
    case 0x41...0x5a: UInt32(byte - 0x41)
    case 0x61...0x7a: UInt32(byte - 0x61) + 26
    case 0x30...0x39: UInt32(byte - 0x30) + 52
    case UInt8(ascii: "+"), UInt8(ascii: "-"): 62
    case UInt8(ascii: "/"), UInt8(ascii: "_"): 63
    default: nil
    }
  }

  /// The content of `b64'..'`, read from just after its opening quote:
  /// base64 or base64url, with or without padding. Whitespace is ignored.
  private mutating func base64(start: Int) throws -> Data {
    var output = Data()
    var accumulator: UInt32 = 0
    var bitCount: UInt32 = 0
    var symbols = 0
    var padding = 0
    while true {
      guard let byte = peek else { throw error("Unterminated byte string.", at: start) }
      if byte == UInt8(ascii: "'") {
        guard symbols % 4 != 1, padding == 0 || (symbols + padding) % 4 == 0 else {
          throw error("The base64 byte string is truncated or wrongly padded.")
        }
        index += 1
        return output
      }
      if byte == UInt8(ascii: "=") {
        padding += 1
      } else if !Self.isWhitespace(byte) {
        guard padding == 0, let value = Self.base64Value(byte) else {
          throw error("Expected a base64 character in the byte string.")
        }
        symbols += 1
        accumulator = (accumulator << 6 | value) & 0xfff
        bitCount += 6
        if bitCount >= 8 {
          bitCount -= 8
          output.append(UInt8(truncatingIfNeeded: accumulator >> bitCount))
        }
      }
      index += 1
    }
  }
}
