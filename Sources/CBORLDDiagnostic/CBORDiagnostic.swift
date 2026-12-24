import CBORLD
import Foundation

/// CBOR diagnostic notation (RFC 8949 section 8): printing items and encoded
/// bytes, an annotated hex dump, and a parser for the notation.
///
/// ```swift
/// let item = try CBORItem.decode(bytes)
/// print(CBORDiagnostic.notation(for: item, options: .pretty))
/// print(try CBORDiagnostic.annotatedHex(bytes))
/// let parsed = try CBORDiagnostic.parse(#"{"a": 1, "b": [2, 3]}"#)
/// ```
///
/// Two views are offered because ``CBORItem`` is a definite-length model:
/// ``notation(for:options:)`` prints what an item means, while
/// ``notation(forEncoded:limits:options:)`` and
/// ``annotatedHex(_:limits:options:)`` read the bytes themselves and so can
/// show indefinite lengths, chunk boundaries, and non-preferred widths.
public enum CBORDiagnostic {
  /// How diagnostic notation is written.
  public struct Options: Sendable, Hashable {
    /// Line layout.
    public enum Layout: Sendable, Hashable {
      /// Everything on one line, as in RFC 8949 Appendix A.
      case singleLine
      /// One array element or map entry per line, indented by `indent`
      /// spaces per nesting level. Empty containers, tags, and string chunks
      /// stay on one line.
      case pretty(indent: Int)
    }

    /// Single line or pretty-printed.
    public var layout: Layout
    /// Append the RFC 8949 section 8.1 width indicator to every float:
    /// `_1` half, `_2` single, `_3` double. With this set,
    /// ``CBORDiagnostic/parse(_:limits:)`` restores each float's width.
    public var floatWidthIndicators: Bool
    /// Append an encoding indicator wherever the encoding is not the
    /// preferred one: `_0`...`_3` after an integer, string, or tag number
    /// and after the opening bracket of an array or map whose argument is
    /// wider than needed, and `_1`...`_3` after a float that would fit a
    /// shorter width. Integer, length, and tag widths are only known to
    /// ``CBORDiagnostic/notation(forEncoded:limits:options:)``; an item
    /// carries no width except for floats.
    public var encodingIndicators: Bool
    /// Write every non-ASCII character of a text string as `\uXXXX`
    /// (a surrogate pair above U+FFFF), as RFC 8949 Appendix A does. When
    /// `false` the characters are written as they are, except for control,
    /// line-separator, bidirectional-formatting, and byte-order-mark
    /// characters, which are always escaped.
    public var escapesNonASCII: Bool
    /// Write a tag 2 or tag 3 bignum as its decimal value, as RFC 8949
    /// Appendix A does. Only a bignum that the parser would produce from that
    /// decimal is folded: a definite-length byte string of 9 to 256 bytes
    /// without a leading zero. Anything else stays `2(h'..')`.
    public var foldsBignums: Bool
    /// Treat the input as a CBOR sequence (RFC 8742) of zero or more items
    /// rather than exactly one. Items are separated by `, `, or by `,` and a
    /// newline when pretty-printing. Used by
    /// ``CBORDiagnostic/notation(forEncoded:limits:options:)``.
    public var sequence: Bool

    public init(
      layout: Layout = .singleLine,
      floatWidthIndicators: Bool = false,
      encodingIndicators: Bool = false,
      escapesNonASCII: Bool = false,
      foldsBignums: Bool = true,
      sequence: Bool = false
    ) {
      self.layout = layout
      self.floatWidthIndicators = floatWidthIndicators
      self.encodingIndicators = encodingIndicators
      self.escapesNonASCII = escapesNonASCII
      self.foldsBignums = foldsBignums
      self.sequence = sequence
    }

    /// Single-line notation with the package defaults.
    public static let singleLine = Self()
    /// Pretty-printed with two-space indentation.
    public static let pretty = Self(layout: .pretty(indent: 2))
    /// The exact style of the RFC 8949 Appendix A table: single line,
    /// ASCII only, bignums as decimal numbers.
    public static let rfc8949 = Self(escapesNonASCII: true)
  }

  /// How ``CBORDiagnostic/annotatedHex(_:limits:options:)`` lays out its
  /// dump.
  public struct HexOptions: Sendable, Hashable {
    /// Prefix every line with the hexadecimal offset of its first byte.
    public var showsOffsets: Bool
    /// Spaces of indentation per nesting level.
    public var indent: Int
    /// Write non-ASCII characters in text comments as `\uXXXX`.
    public var escapesNonASCII: Bool
    /// Treat the input as a CBOR sequence (RFC 8742) rather than one item.
    public var sequence: Bool

    public init(
      showsOffsets: Bool = false,
      indent: Int = 3,
      escapesNonASCII: Bool = false,
      sequence: Bool = false
    ) {
      self.showsOffsets = showsOffsets
      self.indent = indent
      self.escapesNonASCII = escapesNonASCII
      self.sequence = sequence
    }
  }

  /// A failure to parse diagnostic notation, with its position in the text.
  public struct ParseError: Error, Sendable, Hashable, CustomStringConvertible, LocalizedError {
    /// ``CBORLDErrorCode/invalidInput`` for a syntax error, or
    /// ``CBORLDErrorCode/resourceLimit`` when a configured limit was reached.
    public let code: CBORLDErrorCode
    /// What was wrong, without the position.
    public let message: String
    /// The line of the error, counting from 1.
    public let line: Int
    /// The column of the error in characters, counting from 1.
    public let column: Int
    /// The offset of the error in the text's UTF-8 encoding.
    public let utf8Offset: Int

    public init(code: CBORLDErrorCode, message: String, line: Int, column: Int, utf8Offset: Int) {
      self.code = code
      self.message = message
      self.line = line
      self.column = column
      self.utf8Offset = utf8Offset
    }

    /// The position and the message, for example
    /// `line 2, column 7: Expected ':' after the map key.`
    public var description: String { "line \(line), column \(column): \(message)" }

    public var errorDescription: String? { description }
  }
}

// MARK: - Notation

extension CBORDiagnostic {
  /// The diagnostic notation of `item`.
  ///
  /// With ``Options/rfc8949`` this reproduces the "Diagnostic" column of
  /// RFC 8949 Appendix A. Floats are written with the fewest digits that
  /// read back as the same value and always carry a fraction or exponent,
  /// so `1.0` stays distinct from the integer `1`. A NaN is written `NaN`
  /// whatever its payload, which the notation cannot express.
  ///
  /// The result parses back to an equal item with
  /// ``parse(_:limits:)`` when every float has its preferred width or
  /// ``Options/floatWidthIndicators`` is set, NaN payloads aside. A
  /// reserved `simple` value 24...31, which has no encoding, is written
  /// `simple(n)` and does not parse.
  public static func notation(for item: CBORItem, options: Options = .init()) -> String {
    notation(forSequence: [item], options: options)
  }

  /// The diagnostic notation of several items as a CBOR sequence: the items
  /// separated by `, `, or by `,` and a newline when pretty-printing.
  public static func notation(forSequence items: [CBORItem], options: Options = .init()) -> String {
    var writer = NotationWriter(options: options)
    // An explicit stack rather than recursion, so that a deeply nested item
    // cannot exhaust the call stack.
    var pending: [CBORItem] = []
    for item in items {
      pending.append(item)
      while let current = pending.popLast() {
        switch current {
        case .array(let elements):
          writer.open(.array, count: UInt64(elements.count), indicator: "")
          pending.append(contentsOf: elements.reversed())
        case .map(let pairs):
          writer.open(.map, count: UInt64(pairs.count), indicator: "")
          for pair in pairs.reversed() {
            pending.append(pair.value)
            pending.append(pair.key)
          }
        case .tagged(let tag, let content):
          if options.foldsBignums, case .bytes(let magnitude) = content,
            let folded = Scalars.foldedBignum(tag: tag, magnitude: magnitude)
          {
            writer.scalar(folded)
          } else {
            writer.tag(tag, indicator: "")
            pending.append(content)
          }
        case .unsigned(let value):
          writer.scalar(String(value))
        case .negative(let argument):
          writer.scalar(Scalars.negative(argument))
        case .bytes(let data):
          writer.scalar(Scalars.hexString(data))
        case .text(let string):
          writer.scalar(Scalars.quoted(string, escapesNonASCII: options.escapesNonASCII))
        case .bool(let value):
          writer.scalar(value ? "true" : "false")
        case .null:
          writer.scalar("null")
        case .undefined:
          writer.scalar("undefined")
        case .simple(let value):
          writer.scalar(Scalars.simple(value))
        case .float(let float):
          writer.scalar(Scalars.float(float, options: options))
        }
      }
    }
    return writer.output
  }

  /// The diagnostic notation of encoded CBOR, read from the bytes so that it
  /// shows what ``CBORItem`` normalises away.
  ///
  /// Indefinite-length items keep their markers and chunks:
  /// `[_ 1, [2, 3]]`, `{_ "a": 1}`, `(_ h'0102', h'030405')`, and `''_` or
  /// `""_` for an indefinite-length string without chunks. With
  /// ``Options/encodingIndicators`` a non-preferred integer, length, tag, or
  /// float width is marked too, for example `1_0` for `0x1801`. Set
  /// ``Options/sequence`` to read a CBOR sequence.
  ///
  /// The bytes must be well-formed under `limits`, by the same rules as
  /// ``CBORItem/decode(_:limits:)``: whatever that rejects, this rejects,
  /// with the same ``CBORLDError`` codes. For preferred, definite-length
  /// input the result equals ``notation(for:options:)`` of the decoded item.
  public static func notation(
    forEncoded bytes: Data,
    limits: CBORLDDecodingLimits = .init(),
    options: Options = .init()
  ) throws -> String {
    try bytes.withUnsafeBytes { buffer in
      var tokenizer = try EncodedTokenizer(
        buffer: buffer, limits: limits, sequence: options.sequence)
      var writer = NotationWriter(options: options)
      var lookahead: EncodedToken?
      while true {
        let token: EncodedToken
        if let held = lookahead {
          token = held
          lookahead = nil
        } else if let next = try tokenizer.next() {
          token = next
        } else {
          break
        }
        let indicator =
          options.encodingIndicators && !token.hasPreferredArgument
          ? Scalars.widthIndicator(info: token.info) : ""
        switch token.kind {
        case .unsigned:
          writer.scalar(String(token.argument) + indicator)
        case .negative:
          writer.scalar(Scalars.negative(token.argument) + indicator)
        case .bytes:
          writer.scalar(Scalars.hexString(tokenizer.payload(of: token)) + indicator)
        case .text:
          writer.scalar(
            Scalars.quoted(
              tokenizer.text(of: token), escapesNonASCII: options.escapesNonASCII) + indicator)
        case .bytesStart, .textStart:
          // Without chunks the type would be lost in "(_ )", so RFC 8949
          // section 8.1 reserves ''_ and ""_ for that case.
          if let next = try tokenizer.next() {
            if case .stop = next.kind {
              writer.scalar(token.kind == .bytesStart ? "''_" : "\"\"_")
            } else {
              writer.openChunks()
              lookahead = next
            }
          }
        case .array:
          writer.open(.array, count: token.argument, indicator: indicator)
        case .map:
          writer.open(.map, count: token.argument, indicator: indicator)
        case .arrayStart:
          writer.open(.array, count: nil, indicator: "_")
        case .mapStart:
          writer.open(.map, count: nil, indicator: "_")
        case .tag:
          // A bignum is folded only when nothing about its encoding would
          // be hidden by doing so.
          if options.foldsBignums, token.argument == 2 || token.argument == 3,
            indicator.isEmpty, let next = try tokenizer.next()
          {
            if next.kind == .bytes, !next.isChunk,
              !options.encodingIndicators || next.hasPreferredArgument,
              let folded = Scalars.foldedBignum(
                tag: token.argument, magnitude: tokenizer.payload(of: next))
            {
              writer.scalar(folded)
            } else {
              writer.tag(token.argument, indicator: indicator)
              lookahead = next
            }
          } else {
            writer.tag(token.argument, indicator: indicator)
          }
        case .bool(let value):
          writer.scalar(value ? "true" : "false")
        case .null:
          writer.scalar("null")
        case .undefined:
          writer.scalar("undefined")
        case .simple(let value):
          writer.scalar(Scalars.simple(value))
        case .float(let float):
          writer.scalar(Scalars.float(float, options: options))
        case .stop:
          writer.close()
        }
      }
      return writer.output
    }
  }
}

// MARK: - Parsing

extension CBORDiagnostic {
  /// Parses one data item written in diagnostic notation.
  ///
  /// The accepted subset of RFC 8949 section 8 and RFC 8610 Appendix G:
  ///
  /// - integers in decimal or `0x` hexadecimal; one outside the 64-bit range
  ///   becomes a tag 2 or tag 3 bignum
  /// - floats, `NaN`, `Infinity`, and `-Infinity`, in their preferred width
  ///   unless followed by `_1` (half), `_2` (single), or `_3` (double)
  /// - text strings with JSON escapes
  /// - byte strings as `h'..'` (whitespace allowed inside), `b64'..'`
  ///   (base64 or base64url, padding optional), or `'text'`
  /// - arrays, maps with any item as a key, and tags `n(..)`
  /// - `true`, `false`, `null`, `undefined`, and `simple(n)`
  /// - `/ comments /` and `#` comments that run to the end of the line
  ///
  /// Indefinite-length markers (`[_ 1]`, `{_ "a": 1}`, `(_ "a", "b")`,
  /// `''_`) and other encoding indicators are accepted and dropped, since
  /// ``CBORItem`` is a definite-length model that writes shortest arguments.
  ///
  /// `limits` bounds the size of the text in UTF-8 bytes, the nesting depth,
  /// and the items per container, and can reject duplicate map keys.
  ///
  /// - Throws: ``ParseError`` with the line and column of the failure.
  public static func parse(
    _ text: String,
    limits: CBORLDDecodingLimits = .init()
  ) throws -> CBORItem {
    var parser = try NotationParser(text: text, limits: limits)
    return try parser.document()
  }

  /// Parses zero or more data items in diagnostic notation, separated by
  /// commas or just by whitespace, as a CBOR sequence.
  /// `limits.maximumContainerItems` also bounds the number of items.
  ///
  /// - Throws: ``ParseError`` with the line and column of the failure.
  public static func parseSequence(
    _ text: String,
    limits: CBORLDDecodingLimits = .init()
  ) throws -> [CBORItem] {
    var parser = try NotationParser(text: text, limits: limits)
    return try parser.sequence()
  }
}
