import Foundation

/// A CBOR floating-point value together with the width it is encoded in.
///
/// The bit pattern is kept rather than a `Double` so that NaN payloads and
/// the encoded width survive a decode and re-encode unchanged, and so that
/// equality and hashing are exact.
public struct CBORFloat: Sendable, Hashable {
  public enum Width: UInt8, Sendable, Hashable, CaseIterable {
    case half = 16
    case single = 32
    case double = 64
  }

  public let width: Width
  /// The IEEE 754 bit pattern at ``width``, in the low bits.
  public let bits: UInt64

  /// Returns `nil` when `bits` does not fit in `width`.
  public init?(bits: UInt64, width: Width) {
    switch width {
    case .half: guard bits <= UInt64(UInt16.max) else { return nil }
    case .single: guard bits <= UInt64(UInt32.max) else { return nil }
    case .double: break
    }
    self.bits = bits
    self.width = width
  }

  /// The shortest width that represents `value` exactly, as RFC 8949
  /// preferred serialization requires. NaN becomes the half-precision quiet
  /// NaN `0x7e00`.
  public init(_ value: Double) {
    if value.isNaN {
      width = .half
      bits = 0x7e00
    } else if let half = HalfPrecision.exactBits(of: value) {
      width = .half
      bits = UInt64(half)
    } else if Double(Float(value)).bitPattern == value.bitPattern {
      width = .single
      bits = UInt64(Float(value).bitPattern)
    } else {
      width = .double
      bits = value.bitPattern
    }
  }

  /// The value as a `Double`. Exact for every width.
  public var value: Double {
    switch width {
    case .half: HalfPrecision.double(fromBits: UInt16(truncatingIfNeeded: bits))
    case .single: Double(Float(bitPattern: UInt32(truncatingIfNeeded: bits)))
    case .double: Double(bitPattern: bits)
    }
  }

  /// The same value in its preferred (shortest exact) width.
  public var preferred: CBORFloat { CBORFloat(value) }
}

/// One key and value of a CBOR map, in the order they were encoded.
public struct CBORItemPair: Sendable, Hashable {
  public var key: CBORItem
  public var value: CBORItem

  public init(key: CBORItem, value: CBORItem) {
    self.key = key
    self.value = value
  }
}

/// How ``CBORItem/encoded(_:)`` writes an item.
public enum CBORItemEncoding: Sendable, Hashable {
  /// Map entries keep their order and floats keep their width. Integers,
  /// lengths, and tags use the shortest argument. Everything is definite
  /// length.
  case preserving
  /// RFC 8949 section 4.2.1 core deterministic encoding: map keys sorted by
  /// their encoded bytes and floats in their shortest exact width.
  case deterministic
}

/// Any CBOR data item (RFC 8949), independent of CBOR-LD.
///
/// This is the generic data model the diagnostic, CDDL, and COSE modules
/// share. Map entries keep their encoded order, negative integers cover the
/// full CBOR range, and floats keep their encoded width. Tags are carried,
/// never interpreted.
///
/// Items nest by reference, and Swift compares, hashes, encodes, and frees
/// them one stack frame per level. Decoding bounds the depth with
/// ``CBORLDDecodingLimits/maximumNestingDepth``; keep items you build in
/// memory to a few thousand levels at most.
///
/// Equality is Swift's: two `text` items are equal when their strings are
/// canonically equivalent, which is looser than CBOR's byte comparison. Use
/// ``hasSameEncoding(as:)`` where byte-exact comparison matters.
public indirect enum CBORItem: Sendable, Hashable {
  /// Major type 0.
  case unsigned(UInt64)
  /// Major type 1. The integer is `-1 - argument`, so the full range down to
  /// -2^64 is representable.
  case negative(UInt64)
  /// Major type 2.
  case bytes(Data)
  /// Major type 3.
  case text(String)
  /// Major type 4.
  case array([CBORItem])
  /// Major type 5, in encoded order. Duplicate keys are representable.
  case map([CBORItemPair])
  /// Major type 6: a tag number and its content.
  case tagged(UInt64, CBORItem)
  case bool(Bool)
  case null
  case undefined
  /// A simple value other than `false`, `true`, `null`, and `undefined`:
  /// 0...19 or 32...255.
  case simple(UInt8)
  case float(CBORFloat)
}

// MARK: - Convenience

extension CBORItem {
  /// The signed integer `value` as an unsigned or negative item.
  public init(_ value: Int64) {
    self = value >= 0 ? .unsigned(UInt64(value)) : .negative(UInt64(bitPattern: ~value))
  }

  /// A float in its preferred (shortest exact) width.
  public init(_ value: Double) {
    self = .float(CBORFloat(value))
  }

  /// The CBOR major type, 0...7.
  public var majorType: UInt8 {
    switch self {
    case .unsigned: 0
    case .negative: 1
    case .bytes: 2
    case .text: 3
    case .array: 4
    case .map: 5
    case .tagged: 6
    case .bool, .null, .undefined, .simple, .float: 7
    }
  }

  public var unsignedValue: UInt64? {
    if case .unsigned(let value) = self { value } else { nil }
  }

  /// The integer when the item is an unsigned or negative integer that fits
  /// in `Int64`.
  public var integerValue: Int64? {
    switch self {
    case .unsigned(let value): Int64(exactly: value)
    case .negative(let argument):
      argument <= UInt64(Int64.max) ? -1 - Int64(argument) : nil
    default: nil
    }
  }

  public var bytesValue: Data? {
    if case .bytes(let value) = self { value } else { nil }
  }

  public var textValue: String? {
    if case .text(let value) = self { value } else { nil }
  }

  public var arrayValue: [CBORItem]? {
    if case .array(let value) = self { value } else { nil }
  }

  public var mapValue: [CBORItemPair]? {
    if case .map(let value) = self { value } else { nil }
  }

  public var boolValue: Bool? {
    if case .bool(let value) = self { value } else { nil }
  }

  public var floatValue: Double? {
    if case .float(let value) = self { value.value } else { nil }
  }

  /// The tag number when the item is tagged.
  public var tag: UInt64? {
    if case .tagged(let tag, _) = self { tag } else { nil }
  }

  /// The item with every enclosing tag removed.
  public var untagged: CBORItem {
    var item = self
    while case .tagged(_, let content) = item { item = content }
    return item
  }

  /// The value of the first map entry whose key equals `key`. Integer
  /// literals are keys here (`item[1]` looks up the map key 1), which is what
  /// COSE and CWT need; use ``subscript(at:)`` for array positions.
  public subscript(key: CBORItem) -> CBORItem? {
    guard case .map(let pairs) = self else { return nil }
    return pairs.first { $0.key == key }?.value
  }

  /// The array element at `index`, or `nil` when out of range or not an array.
  public subscript(at index: Int) -> CBORItem? {
    guard case .array(let items) = self, items.indices.contains(index) else { return nil }
    return items[index]
  }

  /// Whether both items have the same deterministic encoding. Unlike `==`,
  /// this compares text by its UTF-8 bytes, ignores map order, and treats
  /// floats of different widths as equal when they denote the same value.
  public func hasSameEncoding(as other: CBORItem) -> Bool {
    guard let lhs = try? encoded(.deterministic), let rhs = try? other.encoded(.deterministic)
    else { return false }
    return lhs == rhs
  }
}

extension CBORItem: ExpressibleByIntegerLiteral, ExpressibleByStringLiteral,
  ExpressibleByBooleanLiteral, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral,
  ExpressibleByNilLiteral, ExpressibleByFloatLiteral
{
  public init(integerLiteral value: Int64) { self.init(value) }
  public init(stringLiteral value: String) { self = .text(value) }
  public init(booleanLiteral value: Bool) { self = .bool(value) }
  public init(arrayLiteral elements: CBORItem...) { self = .array(elements) }
  public init(dictionaryLiteral elements: (CBORItem, CBORItem)...) {
    self = .map(elements.map { CBORItemPair(key: $0.0, value: $0.1) })
  }
  public init(nilLiteral: ()) { self = .null }
  public init(floatLiteral value: Double) { self.init(value) }
}

// MARK: - Decoding

extension CBORItem {
  /// Decodes exactly one well-formed CBOR data item that spans all of
  /// `bytes`.
  ///
  /// Text strings must be valid UTF-8. `limits` bounds input size, nesting,
  /// and container sizes, and can reject indefinite lengths and duplicate
  /// map keys. Failures are ``CBORLDError`` values with code
  /// ``CBORLDErrorCode/notCBOR`` or ``CBORLDErrorCode/resourceLimit`` and a
  /// byte offset.
  public static func decode(
    _ bytes: Data,
    limits: CBORLDDecodingLimits = .init()
  ) throws -> CBORItem {
    let (item, count) = try decodePrefix(bytes, limits: limits)
    guard count == bytes.count else {
      throw CBORLDError(
        code: .notCBOR,
        message: "Unexpected trailing bytes after the CBOR data item.",
        diagnostic: .init(byteOffset: count))
    }
    return item
  }

  /// Decodes the one data item at the start of `bytes` and reports how many
  /// bytes it occupies. `limits.maximumInputBytes` applies to all of `bytes`.
  public static func decodePrefix(
    _ bytes: Data,
    limits: CBORLDDecodingLimits = .init()
  ) throws -> (item: CBORItem, byteCount: Int) {
    try bytes.withUnsafeBytes { buffer in
      var parser = try CBORItemParser(buffer: buffer, limits: limits)
      let item = try parser.item(depth: 0)
      return (item, parser.index)
    }
  }

  /// Decodes a CBOR sequence (RFC 8742): zero or more concatenated data
  /// items. `limits.maximumContainerItems` also bounds the number of items.
  public static func decodeSequence(
    _ bytes: Data,
    limits: CBORLDDecodingLimits = .init()
  ) throws -> [CBORItem] {
    try bytes.withUnsafeBytes { buffer in
      var parser = try CBORItemParser(buffer: buffer, limits: limits)
      var items: [CBORItem] = []
      while parser.index < buffer.count {
        guard items.count < limits.maximumContainerItems else {
          throw parser.resourceLimit(
            "CBOR sequence exceeds the configured limit of \(limits.maximumContainerItems) items.")
        }
        items.append(try parser.item(depth: 0))
      }
      return items
    }
  }
}

private struct CBORItemParser {
  let buffer: UnsafeRawBufferPointer
  let limits: CBORLDDecodingLimits
  var index = 0
  private var visited = 0

  init(buffer: UnsafeRawBufferPointer, limits: CBORLDDecodingLimits) throws {
    self.buffer = buffer
    self.limits = limits
    guard limits.maximumInputBytes >= 0, limits.maximumNestingDepth >= 0,
      limits.maximumContainerItems >= 0, limits.cancellationCheckStride > 0
    else {
      throw resourceLimit("CBOR decoding limits must not be negative.")
    }
    guard buffer.count <= limits.maximumInputBytes else {
      throw resourceLimit(
        "CBOR input contains \(buffer.count) bytes; the configured limit is \(limits.maximumInputBytes)."
      )
    }
  }

  func malformed(_ message: String, at offset: Int? = nil) -> CBORLDError {
    .init(
      code: .notCBOR,
      message: message,
      diagnostic: .init(byteOffset: min(offset ?? index, buffer.count)))
  }

  func resourceLimit(_ message: String) -> CBORLDError {
    .init(
      code: .resourceLimit,
      message: message,
      diagnostic: .init(byteOffset: min(index, buffer.count)))
  }

  private mutating func byte() throws -> UInt8 {
    guard index < buffer.count else {
      throw malformed("Unexpected end of CBOR byte sequence.")
    }
    defer { index += 1 }
    return buffer[index]
  }

  private mutating func bigEndian(byteCount: Int) throws -> UInt64 {
    guard byteCount <= buffer.count - index else {
      throw malformed("Unexpected end of CBOR byte sequence.")
    }
    var value: UInt64 = 0
    for offset in 0..<byteCount {
      value = value << 8 | UInt64(buffer[index + offset])
    }
    index += byteCount
    return value
  }

  /// The argument for additional information 0...27.
  private mutating func argument(_ info: UInt8, at start: Int) throws -> UInt64 {
    switch info {
    case 0...23: return UInt64(info)
    case 24: return try bigEndian(byteCount: 1)
    case 25: return try bigEndian(byteCount: 2)
    case 26: return try bigEndian(byteCount: 4)
    case 27: return try bigEndian(byteCount: 8)
    default:
      throw malformed("Reserved CBOR additional information \(info).", at: start)
    }
  }

  private mutating func slice(_ length: UInt64) throws -> UnsafeRawBufferPointer {
    guard length <= UInt64(buffer.count - index) else {
      throw malformed("CBOR string length runs past the end of the input.")
    }
    let count = Int(length)
    defer { index += count }
    return UnsafeRawBufferPointer(rebasing: buffer[index..<(index + count)])
  }

  private func text(_ bytes: UnsafeRawBufferPointer, at start: Int) throws -> String {
    let string: String?
    if #available(macOS 15.0, iOS 18.0, tvOS 18.0, watchOS 11.0, visionOS 2.0, *) {
      string = String(validating: bytes, as: UTF8.self)
    } else {
      string = bytes.isEmpty ? "" : String(bytes: bytes, encoding: .utf8)
    }
    guard let string else {
      throw malformed("CBOR text string is not valid UTF-8.", at: start)
    }
    return string
  }

  private mutating func tick() throws {
    visited &+= 1
    if visited % limits.cancellationCheckStride == 0 {
      try Task.checkCancellation()
    }
  }

  private func requireIndefinite(at start: Int) throws {
    guard limits.allowsIndefiniteLengthItems else {
      throw malformed("Indefinite-length CBOR items are not allowed.", at: start)
    }
  }

  private func atBreak() throws -> Bool {
    guard index < buffer.count else {
      throw malformed("Unexpected end of an indefinite-length CBOR item.")
    }
    return buffer[index] == 0xff
  }

  /// The chunks of an indefinite-length string, which must be definite
  /// length and of the same major type.
  private mutating func chunks(major: UInt8) throws -> [UnsafeRawBufferPointer] {
    var result: [UnsafeRawBufferPointer] = []
    while try !atBreak() {
      try tick()
      let start = index
      let initial = try byte()
      guard initial >> 5 == major, initial & 0x1f != 31 else {
        throw malformed(
          "An indefinite-length string chunk must be a definite-length string of the same type.",
          at: start)
      }
      result.append(try slice(try argument(initial & 0x1f, at: start)))
    }
    index += 1
    return result
  }

  private func checkCount(_ count: UInt64, minimumBytesPerItem: UInt64) throws -> Int {
    guard count <= UInt64(limits.maximumContainerItems) else {
      throw resourceLimit(
        "CBOR container holds \(count) items; the configured limit is \(limits.maximumContainerItems)."
      )
    }
    // Every item takes at least one byte, so a larger count cannot be
    // well-formed. Checking first keeps a hostile count from reserving memory.
    guard count <= UInt64(buffer.count - index) / minimumBytesPerItem else {
      throw malformed("CBOR container length runs past the end of the input.")
    }
    return Int(count)
  }

  mutating func item(depth: Int) throws -> CBORItem {
    guard depth <= limits.maximumNestingDepth else {
      throw resourceLimit(
        "CBOR nesting exceeds the configured depth of \(limits.maximumNestingDepth).")
    }
    try tick()
    let start = index
    let initial = try byte()
    let major = initial >> 5
    let info = initial & 0x1f

    switch major {
    case 0:
      return .unsigned(try argument(info, at: start))
    case 1:
      return .negative(try argument(info, at: start))
    case 2:
      if info == 31 {
        try requireIndefinite(at: start)
        var data = Data()
        for chunk in try chunks(major: 2) { data.append(contentsOf: chunk) }
        return .bytes(data)
      }
      return .bytes(Data(try slice(try argument(info, at: start))))
    case 3:
      if info == 31 {
        try requireIndefinite(at: start)
        // Each chunk must be valid UTF-8 on its own (RFC 8949 section 3.2.3).
        var string = ""
        for chunk in try chunks(major: 3) { string += try text(chunk, at: start) }
        return .text(string)
      }
      return .text(try text(try slice(try argument(info, at: start)), at: start))
    case 4:
      var items: [CBORItem] = []
      if info == 31 {
        try requireIndefinite(at: start)
        while try !atBreak() {
          guard items.count < limits.maximumContainerItems else {
            throw resourceLimit(
              "CBOR container exceeds the configured limit of \(limits.maximumContainerItems) items."
            )
          }
          items.append(try item(depth: depth + 1))
        }
        index += 1
      } else {
        let count = try checkCount(try argument(info, at: start), minimumBytesPerItem: 1)
        items.reserveCapacity(count)
        for _ in 0..<count { items.append(try item(depth: depth + 1)) }
      }
      return .array(items)
    case 5:
      var pairs: [CBORItemPair] = []
      var seen: Set<Data> = []
      func add(_ pair: CBORItemPair, keyStart: Int) throws {
        if limits.rejectDuplicateMapKeys {
          let key = try pair.key.encoded(.deterministic)
          guard seen.insert(key).inserted else {
            throw malformed("Duplicate CBOR map key.", at: keyStart)
          }
        }
        pairs.append(pair)
      }
      if info == 31 {
        try requireIndefinite(at: start)
        while try !atBreak() {
          guard pairs.count < limits.maximumContainerItems else {
            throw resourceLimit(
              "CBOR container exceeds the configured limit of \(limits.maximumContainerItems) items."
            )
          }
          let keyStart = index
          let key = try item(depth: depth + 1)
          try add(CBORItemPair(key: key, value: try item(depth: depth + 1)), keyStart: keyStart)
        }
        index += 1
      } else {
        let count = try checkCount(try argument(info, at: start), minimumBytesPerItem: 2)
        pairs.reserveCapacity(count)
        for _ in 0..<count {
          let keyStart = index
          let key = try item(depth: depth + 1)
          try add(CBORItemPair(key: key, value: try item(depth: depth + 1)), keyStart: keyStart)
        }
      }
      return .map(pairs)
    case 6:
      let tag = try argument(info, at: start)
      return .tagged(tag, try item(depth: depth + 1))
    default:
      switch info {
      case 0...19: return .simple(info)
      case 20: return .bool(false)
      case 21: return .bool(true)
      case 22: return .null
      case 23: return .undefined
      case 24:
        let value = try byte()
        guard value >= 32 else {
          throw malformed(
            "CBOR simple value \(value) must not use the two-byte encoding.", at: start)
        }
        return .simple(value)
      case 25:
        return .float(CBORFloat(bits: try bigEndian(byteCount: 2), width: .half)!)
      case 26:
        return .float(CBORFloat(bits: try bigEndian(byteCount: 4), width: .single)!)
      case 27:
        return .float(CBORFloat(bits: try bigEndian(byteCount: 8), width: .double)!)
      case 31:
        throw malformed("Unexpected CBOR break outside an indefinite-length item.", at: start)
      default:
        throw malformed("Reserved CBOR additional information \(info).", at: start)
      }
    }
  }
}

// MARK: - Encoding

extension CBORItem {
  /// The item's CBOR encoding.
  ///
  /// Throws ``CBORLDErrorCode/invalidInput`` for a `simple` value in the
  /// reserved range 24...31, which has no well-formed encoding, and for
  /// 20...23, which are the `bool`, `null`, and `undefined` cases.
  public func encoded(_ encoding: CBORItemEncoding = .preserving) throws -> Data {
    var output = Data()
    try append(to: &output, encoding: encoding)
    return output
  }

  private static func appendHead(major: UInt8, argument: UInt64, to output: inout Data) {
    let high = major << 5
    switch argument {
    case 0...23:
      output.append(high | UInt8(argument))
    case 24...0xff:
      output.append(high | 24)
      output.append(UInt8(argument))
    case 0x100...0xffff:
      output.append(high | 25)
      appendBigEndian(argument, byteCount: 2, to: &output)
    case 0x1_0000...0xffff_ffff:
      output.append(high | 26)
      appendBigEndian(argument, byteCount: 4, to: &output)
    default:
      output.append(high | 27)
      appendBigEndian(argument, byteCount: 8, to: &output)
    }
  }

  private static func appendBigEndian(_ value: UInt64, byteCount: Int, to output: inout Data) {
    for shift in stride(from: (byteCount - 1) * 8, through: 0, by: -8) {
      output.append(UInt8(truncatingIfNeeded: value >> UInt64(shift)))
    }
  }

  private func append(to output: inout Data, encoding: CBORItemEncoding) throws {
    switch self {
    case .unsigned(let value):
      Self.appendHead(major: 0, argument: value, to: &output)
    case .negative(let argument):
      Self.appendHead(major: 1, argument: argument, to: &output)
    case .bytes(let data):
      Self.appendHead(major: 2, argument: UInt64(data.count), to: &output)
      output.append(data)
    case .text(let string):
      let utf8 = Data(string.utf8)
      Self.appendHead(major: 3, argument: UInt64(utf8.count), to: &output)
      output.append(utf8)
    case .array(let items):
      Self.appendHead(major: 4, argument: UInt64(items.count), to: &output)
      for item in items { try item.append(to: &output, encoding: encoding) }
    case .map(let pairs):
      Self.appendHead(major: 5, argument: UInt64(pairs.count), to: &output)
      switch encoding {
      case .preserving:
        for pair in pairs {
          try pair.key.append(to: &output, encoding: encoding)
          try pair.value.append(to: &output, encoding: encoding)
        }
      case .deterministic:
        var entries: [(key: Data, value: CBORItem)] = []
        entries.reserveCapacity(pairs.count)
        for pair in pairs {
          entries.append((try pair.key.encoded(.deterministic), pair.value))
        }
        // A stable sort keeps duplicate keys in their original order.
        let order = entries.indices.sorted { lhs, rhs in
          let left = entries[lhs].key
          let right = entries[rhs].key
          return left == right ? lhs < rhs : left.lexicographicallyPrecedes(right)
        }
        for index in order {
          output.append(entries[index].key)
          try entries[index].value.append(to: &output, encoding: encoding)
        }
      }
    case .tagged(let tag, let content):
      Self.appendHead(major: 6, argument: tag, to: &output)
      try content.append(to: &output, encoding: encoding)
    case .bool(let value):
      output.append(value ? 0xf5 : 0xf4)
    case .null:
      output.append(0xf6)
    case .undefined:
      output.append(0xf7)
    case .simple(let value):
      switch value {
      case 0...19:
        output.append(0xe0 | value)
      case 20...23:
        // Written out, these bytes decode as `bool`, `null`, or `undefined`,
        // so the item would not survive a round trip.
        throw CBORLDError.invalidInput(
          "CBOR simple value \(value) is false, true, null, or undefined; use that case instead.")
      case 24...31:
        throw CBORLDError.invalidInput(
          "CBOR simple value \(value) is reserved and has no well-formed encoding.")
      default:
        output.append(0xf8)
        output.append(value)
      }
    case .float(let stored):
      let float = encoding == .deterministic ? stored.preferred : stored
      switch float.width {
      case .half:
        output.append(0xf9)
        Self.appendBigEndian(float.bits, byteCount: 2, to: &output)
      case .single:
        output.append(0xfa)
        Self.appendBigEndian(float.bits, byteCount: 4, to: &output)
      case .double:
        output.append(0xfb)
        Self.appendBigEndian(float.bits, byteCount: 8, to: &output)
      }
    }
  }
}
