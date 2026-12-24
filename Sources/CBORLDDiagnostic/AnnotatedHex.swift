import CBORLD
import Foundation

extension CBORDiagnostic {
  /// An annotated hex dump of encoded CBOR in the style of cbor.me: one head
  /// per line, indented by nesting, with a comment saying what it is.
  ///
  /// ```
  /// a2             # map(2)
  ///    61          # text(1)
  ///       61       # "a"
  ///    01          # unsigned(1)
  ///    61          # text(1)
  ///       62       # "b"
  ///    82          # array(2)
  ///       02       # unsigned(2)
  ///       03       # unsigned(3)
  /// ```
  ///
  /// A head's initial byte is separated from its argument bytes (`19 03e8`),
  /// and a string's content follows its head on a line of its own. The
  /// comments name the encoding rather than the value: `negative(n)` shows
  /// the argument `n`, which stands for the integer `-1 - n`; an
  /// indefinite length is `*`; a float is `float16`, `float32`, or `float64`
  /// by its width. Byte string content is shown as `'text'` when it is all
  /// printable ASCII and as `h'..'` otherwise.
  ///
  /// Every byte of the input appears exactly once, in order, so the dump is
  /// lossless. The bytes must be well-formed under `limits`, by the same
  /// rules as ``CBORItem/decode(_:limits:)``.
  public static func annotatedHex(
    _ bytes: Data,
    limits: CBORLDDecodingLimits = .init(),
    options: HexOptions = .init()
  ) throws -> String {
    try bytes.withUnsafeBytes { buffer in
      var tokenizer = try EncodedTokenizer(
        buffer: buffer, limits: limits, sequence: options.sequence)
      var lines: [HexLine] = []
      let indent = max(0, options.indent)
      while let token = try tokenizer.next() {
        let head = buffer[token.offset..<(token.offset + token.headLength)]
        var hex = String(repeating: " ", count: indent * token.depth)
        hex += Scalars.hex(head.prefix(1))
        if head.count > 1 { hex += " " + Scalars.hex(head.dropFirst()) }
        lines.append(HexLine(offset: token.offset, hex: hex, comment: comment(for: token)))

        if !token.payload.isEmpty {
          let content = tokenizer.payload(of: token)
          let comment =
            token.kind == .text
            ? Scalars.quoted(
              tokenizer.text(of: token), escapesNonASCII: options.escapesNonASCII)
            : byteStringComment(content)
          lines.append(
            HexLine(
              offset: token.payload.lowerBound,
              hex: String(repeating: " ", count: indent * (token.depth + 1)) + Scalars.hex(content),
              comment: comment))
        }
      }
      return render(lines, byteCount: buffer.count, showsOffsets: options.showsOffsets)
    }
  }

  private struct HexLine {
    var offset: Int
    var hex: String
    var comment: String
  }

  /// Lines wider than this do not push the comment column out; they carry
  /// their comment two spaces after the bytes instead.
  private static let widestAlignedLine = 48
  /// The comment column is never nearer than this.
  private static let minimumCommentColumn = 15

  private static func render(_ lines: [HexLine], byteCount: Int, showsOffsets: Bool) -> String {
    var widest = 0
    for line in lines {
      let width = line.hex.utf8.count
      if width <= widestAlignedLine { widest = max(widest, width) }
    }
    let column = max(minimumCommentColumn, widest + 2)
    let offsetDigits = max(4, String(max(0, byteCount - 1), radix: 16).count)

    var output = ""
    for (position, line) in lines.enumerated() {
      if position > 0 { output += "\n" }
      if showsOffsets {
        let digits = String(line.offset, radix: 16)
        output += String(repeating: "0", count: max(0, offsetDigits - digits.count))
        output += digits
        output += "  "
      }
      output += line.hex
      output += String(repeating: " ", count: max(2, column - line.hex.utf8.count))
      output += "# "
      output += line.comment
    }
    return output
  }

  private static func comment(for token: EncodedToken) -> String {
    switch token.kind {
    case .unsigned: "unsigned(\(token.argument))"
    case .negative: "negative(\(token.argument))"
    case .bytes: "bytes(\(token.argument))"
    case .text: "text(\(token.argument))"
    case .bytesStart: "bytes(*)"
    case .textStart: "text(*)"
    case .array: "array(\(token.argument))"
    case .map: "map(\(token.argument))"
    case .arrayStart: "array(*)"
    case .mapStart: "map(*)"
    case .tag: "tag(\(token.argument))"
    case .bool(let value): value ? "true" : "false"
    case .null: "null"
    case .undefined: "undefined"
    case .simple(let value): "simple(\(value))"
    case .float(let float): "float\(float.width.rawValue)(\(Scalars.floatText(float.value)))"
    case .stop: "break"
    }
  }

  /// Byte string content as `'text'` when that is unambiguous, else `h'..'`.
  private static func byteStringComment(_ content: UnsafeRawBufferPointer) -> String {
    // Printable ASCII other than the quote and the backslash.
    let isPlain = content.allSatisfy { $0 >= 0x20 && $0 < 0x7f && $0 != 0x27 && $0 != 0x5c }
    return isPlain
      ? "'" + String(decoding: content, as: UTF8.self) + "'" : Scalars.hexString(content)
  }
}
