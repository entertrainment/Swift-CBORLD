import CBORLD
import Foundation

/// One head of encoded CBOR, with any string content that follows it.
struct EncodedToken {
  enum Kind: Equatable {
    case unsigned
    case negative
    /// A definite-length string, or one chunk of an indefinite-length one.
    case bytes
    case text
    /// The start of an indefinite-length string; its chunks follow, then
    /// ``stop``.
    case bytesStart
    case textStart
    /// A definite-length container; the argument is its count.
    case array
    case map
    /// An indefinite-length container; its items follow, then ``stop``.
    case arrayStart
    case mapStart
    /// A tag; the argument is the tag number and the next item its content.
    case tag
    case bool(Bool)
    case null
    case undefined
    case simple(UInt8)
    case float(CBORFloat)
    /// The break that ends an indefinite-length item.
    case stop
  }

  var kind: Kind
  /// The offset of the initial byte.
  var offset: Int
  /// The initial byte and its argument bytes: 1, 2, 3, 5, or 9.
  var headLength: Int
  var info: UInt8
  var argument: UInt64
  /// The string content after the head; empty for everything else.
  var payload: Range<Int>
  /// The number of enclosing containers, tags, and indefinite-length
  /// strings.
  var depth: Int
  /// Whether this is a chunk of an indefinite-length string.
  var isChunk = false

  /// Whether the argument uses the shortest form that can hold it.
  var hasPreferredArgument: Bool {
    switch info {
    case 24: argument >= 24
    case 25: argument > 0xff
    case 26: argument > 0xffff
    case 27: argument > 0xffff_ffff
    default: true
    }
  }
}

/// Reads encoded CBOR one head at a time without building a tree.
///
/// Well-formedness and limits follow ``CBORItem/decode(_:limits:)`` check
/// for check, in the same order, so both accept and reject the same input
/// with the same error codes. Nesting is tracked on an explicit stack, not
/// the call stack.
struct EncodedTokenizer {
  private enum FrameKind {
    case array
    case map
    case tag
    case byteChunks
    case textChunks
  }

  private struct Frame {
    var kind: FrameKind
    /// Items still expected, or `nil` when indefinite length. A map counts
    /// keys and values separately.
    var remaining: UInt64?
    /// Items completed so far; for a map, keys and values.
    var completed = 0
    /// The bytes of the map key most recently read.
    var keyStart = 0
    var keyEnd = 0
    var seenKeys: Set<Data> = []
  }

  let buffer: UnsafeRawBufferPointer
  let limits: CBORLDDecodingLimits
  let sequence: Bool
  private(set) var index = 0
  private var visited = 0
  private var frames: [Frame] = []
  private var topLevelItems = 0

  init(buffer: UnsafeRawBufferPointer, limits: CBORLDDecodingLimits, sequence: Bool) throws {
    self.buffer = buffer
    self.limits = limits
    self.sequence = sequence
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

  // MARK: Errors

  private func malformed(_ message: String, at offset: Int? = nil) -> CBORLDError {
    .init(
      code: .notCBOR,
      message: message,
      diagnostic: .init(byteOffset: min(offset ?? index, buffer.count)))
  }

  private func resourceLimit(_ message: String) -> CBORLDError {
    .init(
      code: .resourceLimit,
      message: message,
      diagnostic: .init(byteOffset: min(index, buffer.count)))
  }

  // MARK: Content

  /// The string content of `token`.
  func payload(of token: EncodedToken) -> UnsafeRawBufferPointer {
    UnsafeRawBufferPointer(rebasing: buffer[token.payload])
  }

  /// The content of a text token, which was validated when it was read.
  func text(of token: EncodedToken) -> String {
    String(decoding: payload(of: token), as: UTF8.self)
  }

  // MARK: Reading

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

  private mutating func slice(_ length: UInt64) throws -> Range<Int> {
    guard length <= UInt64(buffer.count - index) else {
      throw malformed("CBOR string length runs past the end of the input.")
    }
    let count = Int(length)
    defer { index += count }
    return index..<(index + count)
  }

  private func requireUTF8(_ range: Range<Int>, at start: Int) throws {
    var bytes = buffer[range].makeIterator()
    var codec = UTF8()
    while true {
      switch codec.decode(&bytes) {
      case .scalarValue: continue
      case .emptyInput: return
      case .error: throw malformed("CBOR text string is not valid UTF-8.", at: start)
      }
    }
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

  private func checkCount(_ count: UInt64, minimumBytesPerItem: UInt64) throws -> UInt64 {
    guard count <= UInt64(limits.maximumContainerItems) else {
      throw resourceLimit(
        "CBOR container holds \(count) items; the configured limit is \(limits.maximumContainerItems)."
      )
    }
    // Every item takes at least one byte, so a larger count cannot be
    // well-formed.
    guard count <= UInt64(buffer.count - index) / minimumBytesPerItem else {
      throw malformed("CBOR container length runs past the end of the input.")
    }
    return count
  }

  // MARK: Tokens

  /// The next head, or `nil` at the end of well-formed input.
  mutating func next() throws -> EncodedToken? {
    guard let frame = frames.last else {
      if sequence {
        guard index < buffer.count else { return nil }
        guard topLevelItems < limits.maximumContainerItems else {
          throw resourceLimit(
            "CBOR sequence exceeds the configured limit of \(limits.maximumContainerItems) items.")
        }
      } else if topLevelItems > 0 {
        guard index == buffer.count else {
          throw malformed("Unexpected trailing bytes after the CBOR data item.")
        }
        return nil
      }
      topLevelItems += 1
      return try head()
    }

    switch frame.kind {
    case .byteChunks, .textChunks:
      if try atBreak() { return try stop() }
      return try chunk(major: frame.kind == .byteChunks ? 2 : 3)
    case .array, .map:
      let startsEntry = frame.kind == .array || frame.completed % 2 == 0
      if frame.remaining == nil, startsEntry {
        if try atBreak() { return try stop() }
        let entries = frame.kind == .array ? frame.completed : frame.completed / 2
        guard entries < limits.maximumContainerItems else {
          throw resourceLimit(
            "CBOR container exceeds the configured limit of \(limits.maximumContainerItems) items."
          )
        }
      }
      if frame.kind == .map, startsEntry { frames[frames.count - 1].keyStart = index }
    case .tag:
      break
    }
    return try head()
  }

  private mutating func stop() throws -> EncodedToken {
    let token = EncodedToken(
      kind: .stop, offset: index, headLength: 1, info: 31, argument: 0,
      payload: index..<index, depth: frames.count)
    index += 1
    frames.removeLast()
    try itemCompleted()
    return token
  }

  /// One chunk of an indefinite-length string, which must be definite
  /// length and of the same major type.
  private mutating func chunk(major: UInt8) throws -> EncodedToken {
    try tick()
    let start = index
    let initial = try byte()
    let info = initial & 0x1f
    guard initial >> 5 == major, info != 31 else {
      throw malformed(
        "An indefinite-length string chunk must be a definite-length string of the same type.",
        at: start)
    }
    let argument = try argument(info, at: start)
    let headLength = index - start
    let payload = try slice(argument)
    // Each chunk must be valid UTF-8 on its own (RFC 8949 section 3.2.3).
    if major == 3 { try requireUTF8(payload, at: start) }
    return EncodedToken(
      kind: major == 2 ? .bytes : .text, offset: start, headLength: headLength, info: info,
      argument: argument, payload: payload, depth: frames.count, isChunk: true)
  }

  /// The head of a data item.
  private mutating func head() throws -> EncodedToken {
    let depth = frames.count
    guard depth <= limits.maximumNestingDepth else {
      throw resourceLimit(
        "CBOR nesting exceeds the configured depth of \(limits.maximumNestingDepth).")
    }
    try tick()
    let start = index
    let initial = try byte()
    let major = initial >> 5
    let info = initial & 0x1f
    var token = EncodedToken(
      kind: .unsigned, offset: start, headLength: 1, info: info, argument: 0,
      payload: index..<index, depth: depth)
    /// Whether the token is a whole item, rather than one that opens a
    /// container, tag, or indefinite-length string.
    var complete = true

    switch major {
    case 0, 1:
      token.argument = try argument(info, at: start)
      token.kind = major == 0 ? .unsigned : .negative
    case 2, 3:
      if info == 31 {
        try requireIndefinite(at: start)
        token.kind = major == 2 ? .bytesStart : .textStart
        frames.append(Frame(kind: major == 2 ? .byteChunks : .textChunks))
        complete = false
      } else {
        token.argument = try argument(info, at: start)
        token.headLength = index - start
        token.payload = try slice(token.argument)
        if major == 3 { try requireUTF8(token.payload, at: start) }
        token.kind = major == 2 ? .bytes : .text
      }
    case 4, 5:
      if info == 31 {
        try requireIndefinite(at: start)
        token.kind = major == 4 ? .arrayStart : .mapStart
        frames.append(Frame(kind: major == 4 ? .array : .map))
        complete = false
      } else {
        let perEntry: UInt64 = major == 4 ? 1 : 2
        let count = try checkCount(
          try argument(info, at: start), minimumBytesPerItem: perEntry)
        token.argument = count
        token.kind = major == 4 ? .array : .map
        if count > 0 {
          // checkCount bounded the count by the input size, so doubling a
          // map's cannot overflow.
          frames.append(Frame(kind: major == 4 ? .array : .map, remaining: count * perEntry))
          complete = false
        }
      }
    case 6:
      token.argument = try argument(info, at: start)
      token.kind = .tag
      frames.append(Frame(kind: .tag, remaining: 1))
      complete = false
    default:
      switch info {
      case 0...19:
        token.kind = .simple(info)
      case 20:
        token.kind = .bool(false)
      case 21:
        token.kind = .bool(true)
      case 22:
        token.kind = .null
      case 23:
        token.kind = .undefined
      case 24:
        let value = try byte()
        guard value >= 32 else {
          throw malformed(
            "CBOR simple value \(value) must not use the two-byte encoding.", at: start)
        }
        token.argument = UInt64(value)
        token.kind = .simple(value)
      case 25, 26, 27:
        let width: CBORFloat.Width = info == 25 ? .half : info == 26 ? .single : .double
        let bits = try bigEndian(byteCount: Int(width.rawValue) / 8)
        guard let float = CBORFloat(bits: bits, width: width) else {
          throw malformed("CBOR float does not fit its width.", at: start)
        }
        token.argument = bits
        token.kind = .float(float)
      case 31:
        throw malformed("Unexpected CBOR break outside an indefinite-length item.", at: start)
      default:
        throw malformed("Reserved CBOR additional information \(info).", at: start)
      }
    }
    if token.payload.isEmpty { token.headLength = index - start }
    if complete { try itemCompleted() }
    return token
  }

  /// Records that a whole item ended at ``index`` and pops every tag and
  /// definite-length container that it completes.
  private mutating func itemCompleted() throws {
    while !frames.isEmpty {
      let last = frames.count - 1
      switch frames[last].kind {
      case .tag:
        frames.removeLast()
      case .byteChunks, .textChunks:
        return
      case .array, .map:
        frames[last].completed += 1
        if frames[last].kind == .map {
          if frames[last].completed % 2 == 1 {
            frames[last].keyEnd = index
          } else if limits.rejectDuplicateMapKeys {
            try requireNewKey(inFrame: last)
          }
        }
        guard let remaining = frames[last].remaining else { return }
        if remaining > 1 {
          frames[last].remaining = remaining - 1
          return
        }
        frames.removeLast()
      }
    }
  }

  /// Rejects a map key whose deterministic encoding was already seen in the
  /// same map, as ``CBORItem/decode(_:limits:)`` does.
  private mutating func requireNewKey(inFrame position: Int) throws {
    let start = frames[position].keyStart
    let encoded = Data(buffer[start..<frames[position].keyEnd])
    // The key is already known to be well-formed, and any map inside it has
    // had its own keys checked.
    var keyLimits = limits
    keyLimits.rejectDuplicateMapKeys = false
    let key = try CBORItem.decode(encoded, limits: keyLimits).encoded(.deterministic)
    guard frames[position].seenKeys.insert(key).inserted else {
      throw malformed("Duplicate CBOR map key.", at: start)
    }
  }
}
