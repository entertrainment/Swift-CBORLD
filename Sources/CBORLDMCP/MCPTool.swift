import CBORLD
import Foundation

/// One tool a model can call through the server.
///
/// A tool is a value: it holds no per-connection state, and everything a call
/// needs arrives in `arguments` and `context`. Register tools by passing them
/// to ``MCPServer/init(tools:configuration:)``:
///
/// ```swift
/// struct EchoTool: MCPTool {
///   let name = "echo"
///   let description = "Returns the given text unchanged."
///   let inputSchema: JSONValue = [
///     "type": "object",
///     "properties": ["text": ["type": "string"]],
///     "required": ["text"],
///     "additionalProperties": false,
///   ]
///
///   func call(_ arguments: JSONValue, context: MCPToolContext) async throws -> MCPToolResult {
///     .text(arguments.objectValue?["text"]?.stringValue ?? "")
///   }
/// }
///
/// let server = try MCPServer(tools: CBORLDTools.all + [EchoTool()])
/// ```
///
/// Before ``call(_:context:)`` runs, the server checks `arguments` against
/// ``inputSchema``, so a tool sees only an object that satisfies its schema.
/// Declare `"additionalProperties": false` to have unknown keys rejected.
///
/// Report a failure by throwing ``MCPToolError`` or a `CBORLDError`; the
/// server turns either into a result with `isError: true` that carries the
/// error's code and message, which is what the protocol asks for so the model
/// can correct its call. Do not write to standard output from a tool: on the
/// stdio transport it carries only protocol messages.
public protocol MCPTool: Sendable {
  /// The unique name clients call the tool by: 1 to 128 characters from
  /// `A-Z`, `a-z`, `0-9`, `_`, `-`, and `.`.
  var name: String { get }
  /// A short display name. Sent to clients on protocol revisions that define
  /// it (2025-06-18 and later).
  var title: String? { get }
  /// What the tool does, when to use it, the input forms it takes, and its
  /// limits, written for a model.
  var description: String { get }
  /// A JSON Schema 2020-12 object schema for the arguments. The root must
  /// have `"type": "object"`, and the schema may use only the keywords in
  /// ``MCPServer/supportedSchemaKeywords``; registration fails otherwise, so
  /// no constraint is ever silently unenforced.
  var inputSchema: JSONValue { get }
  /// Behavior hints for clients. Sent on protocol revisions that define them
  /// (2025-03-26 and later).
  var annotations: MCPToolAnnotations? { get }

  /// Runs the tool. `arguments` is a JSON object that satisfies
  /// ``inputSchema``.
  func call(_ arguments: JSONValue, context: MCPToolContext) async throws -> MCPToolResult
}

extension MCPTool {
  public var title: String? { nil }
  public var annotations: MCPToolAnnotations? { nil }
}

/// Hints that describe a tool's behavior to clients. They are advisory:
/// clients treat them as untrusted unless they trust the server.
public struct MCPToolAnnotations: Sendable, Hashable {
  /// A display name for the tool.
  public var title: String?
  /// The tool does not modify its environment.
  public var readOnlyHint: Bool?
  /// The tool may perform destructive updates. Meaningful only when
  /// ``readOnlyHint`` is false.
  public var destructiveHint: Bool?
  /// Repeating a call with the same arguments has no additional effect.
  /// Meaningful only when ``readOnlyHint`` is false.
  public var idempotentHint: Bool?
  /// The tool may interact with an open world of external entities, such as
  /// the network.
  public var openWorldHint: Bool?

  public init(
    title: String? = nil,
    readOnlyHint: Bool? = nil,
    destructiveHint: Bool? = nil,
    idempotentHint: Bool? = nil,
    openWorldHint: Bool? = nil
  ) {
    self.title = title
    self.readOnlyHint = readOnlyHint
    self.destructiveHint = destructiveHint
    self.idempotentHint = idempotentHint
    self.openWorldHint = openWorldHint
  }

  /// A tool that only computes over its arguments and files it is allowed to
  /// read: it changes nothing and contacts nothing.
  public static func readOnly(title: String? = nil) -> Self {
    Self(
      title: title, readOnlyHint: true, destructiveHint: false, idempotentHint: true,
      openWorldHint: false)
  }

  var json: JSONValue {
    var object: [String: JSONValue] = [:]
    if let title { object["title"] = .string(title) }
    if let readOnlyHint { object["readOnlyHint"] = .bool(readOnlyHint) }
    if let destructiveHint { object["destructiveHint"] = .bool(destructiveHint) }
    if let idempotentHint { object["idempotentHint"] = .bool(idempotentHint) }
    if let openWorldHint { object["openWorldHint"] = .bool(openWorldHint) }
    return .object(object)
  }
}

/// One block of a tool result. The server returns text only; images, audio,
/// and resource links are not supported.
public enum MCPContent: Sendable, Hashable {
  /// Text for the model to read.
  case text(String)
}

/// What a tool call returns.
public struct MCPToolResult: Sendable, Hashable {
  /// The result as the model reads it.
  public var content: [MCPContent]
  /// The same result as a JSON value, for clients that read structured
  /// content. The server sends it on protocol revisions that define it
  /// (2025-06-18 and later), and only while it fits the output limit together
  /// with ``content``.
  public var structuredContent: JSONValue?
  /// Whether the call failed. A failed call is still a result, not a protocol
  /// error, so the model sees it and can correct its arguments.
  public var isError: Bool

  public init(
    content: [MCPContent],
    structuredContent: JSONValue? = nil,
    isError: Bool = false
  ) {
    self.content = content
    self.structuredContent = structuredContent
    self.isError = isError
  }

  /// A plain text result.
  public static func text(_ text: String) -> Self {
    Self(content: [.text(text)])
  }

  /// A JSON result: `value` as structured content and, as text, its compact
  /// serialization with sorted keys. Throws ``MCPToolError`` when `value`
  /// holds a number JSON cannot represent (NaN or an infinity).
  public static func json(_ value: JSONValue) throws -> Self {
    Self(content: [.text(try JSONText.string(value))], structuredContent: value)
  }

  /// A failed call, reported as `{"error": {"code", "message", "diagnostic"}}`.
  public static func failure(
    code: String,
    message: String,
    diagnostic: String? = nil
  ) -> Self {
    var error: [String: JSONValue] = ["code": .string(code), "message": .string(message)]
    if let diagnostic { error["diagnostic"] = .string(diagnostic) }
    let value: JSONValue = ["error": .object(error)]
    // Strings always serialize, so the fallback is unreachable.
    let text = (try? JSONText.string(value)) ?? "{\"error\":{\"code\":\"\(code)\"}}"
    return Self(content: [.text(text)], structuredContent: value, isError: true)
  }
}

/// A failure a tool reports to the model. The server returns it as a result
/// with `isError: true`.
public struct MCPToolError: Error, Sendable, Equatable, CustomStringConvertible {
  /// A stable, machine-readable code such as `ERR_INVALID_ARGUMENTS`.
  public let code: String
  /// What went wrong, in a sentence the model can act on.
  public let message: String
  /// Where it went wrong, when that is known.
  public let diagnostic: String?

  public init(code: String, message: String, diagnostic: String? = nil) {
    self.code = code
    self.message = message
    self.diagnostic = diagnostic
  }

  public var description: String { "\(code): \(message)" }

  /// The arguments do not satisfy the tool's schema or its documented rules.
  public static let invalidArgumentsCode = "ERR_INVALID_ARGUMENTS"
  /// The path is outside the allowed directories, or file access is off.
  public static let fileAccessDeniedCode = "ERR_FILE_ACCESS_DENIED"
  /// The path is inside an allowed directory but cannot be read as a file.
  public static let fileNotReadableCode = "ERR_FILE_NOT_READABLE"
  /// An input or an output is larger than the server's limits. This is the
  /// library's `ERR_RESOURCE_LIMIT`.
  public static let resourceLimitCode = CBORLDErrorCode.resourceLimit.rawValue
  /// The tool failed in a way it did not anticipate.
  public static let internalCode = "ERR_INTERNAL"

  public static func invalidArguments(_ message: String) -> Self {
    Self(code: invalidArgumentsCode, message: message)
  }

  public static func resourceLimit(_ message: String) -> Self {
    Self(code: resourceLimitCode, message: message)
  }
}

/// Size bounds the server applies to every message and tool call.
public struct MCPLimits: Sendable, Hashable {
  /// The smallest output limit: room for a truncation notice.
  public static let minimumOutputBytes = 1_024

  /// The most bytes one input may hold: a decoded `hex` or `base64` value, a
  /// file named by `path`, or the serialized size of an inline JSON document.
  public var maximumInputBytes: Int
  /// The most bytes of text and structured content one tool result may
  /// carry. Longer text is cut, and the result says so.
  public var maximumOutputBytes: Int
  /// The most bytes one protocol message (one line) may hold.
  public var maximumMessageBytes: Int

  /// The defaults are 1 MiB of input and 256 KiB of output. When
  /// `maximumMessageBytes` is `nil` it is derived from the input limit, with
  /// room for a hexadecimal input and its inline contexts. An output limit
  /// below ``minimumOutputBytes`` is raised to it.
  public init(
    maximumInputBytes: Int = 1_048_576,
    maximumOutputBytes: Int = 262_144,
    maximumMessageBytes: Int? = nil
  ) {
    let input = max(0, maximumInputBytes)
    self.maximumInputBytes = input
    self.maximumOutputBytes = max(Self.minimumOutputBytes, maximumOutputBytes)
    let (product, overflow) = input.multipliedReportingOverflow(by: 4)
    let derived = overflow ? Int.max : product.addingReportingOverflow(65_536).partialValue
    self.maximumMessageBytes = max(1_024, maximumMessageBytes ?? max(derived, 65_536))
  }
}

/// How strictly a tool parses CBOR it was handed. The names match the
/// `cborld` command's `--untrusted` and `--untrusted-deterministic` flags.
public enum MCPInputPolicy: String, Sendable, Hashable, CaseIterable {
  /// Bounded parsing that accepts any compatible representation but rejects
  /// duplicate map keys and indefinite-length items. The default.
  case untrusted
  /// ``untrusted`` plus the exact RFC 8949 length-first deterministic bytes.
  case untrustedDeterministic = "untrusted-deterministic"
  /// The library's permissive defaults: duplicate keys and indefinite
  /// lengths are accepted. Input size stays bounded by the server.
  case permissive
}

/// What the server gives a tool for one call: its limits and guarded access
/// to input bytes.
public struct MCPToolContext: Sendable {
  /// The server's size bounds.
  public let limits: MCPLimits
  /// Reads files inside the directories the server was started with.
  public let files: MCPFileAccess
  /// The protocol revision the call arrived under.
  public let protocolVersion: String

  public init(limits: MCPLimits, files: MCPFileAccess, protocolVersion: String) {
    self.limits = limits
    self.files = files
    self.protocolVersion = protocolVersion
  }

  /// JSON Schema properties for the three byte-input forms, to merge into a
  /// tool's `properties`. `what` names the bytes in the descriptions.
  public static func byteInputProperties(_ what: String) -> [String: JSONValue] {
    [
      "hex": [
        "type": "string",
        "description": .string(
          "\(what) as hexadecimal text. Whitespace and a leading 0x are ignored."),
      ],
      "base64": [
        "type": "string",
        "description": .string(
          "\(what) as base64 (standard or URL-safe alphabet, padding optional)."),
      ],
      "path": [
        "type": "string",
        "description": .string(
          "Absolute path of a file holding \(what). Readable only inside a directory the server was started with (--allow-dir); otherwise the call fails."
        ),
      ],
    ]
  }

  /// Whether `arguments` names any byte input.
  public func hasByteInput(_ arguments: JSONValue) -> Bool {
    let object = arguments.objectValue ?? [:]
    return ["hex", "base64", "path"].contains { object[$0] != nil }
  }

  /// The bytes named by exactly one of the `hex`, `base64`, or `path`
  /// arguments, at most ``MCPLimits/maximumInputBytes`` long.
  ///
  /// Throws ``MCPToolError`` when none or several are given, when the text is
  /// not valid hexadecimal or base64, when the path is not allowed, or when
  /// the input is too large.
  public func bytes(from arguments: JSONValue) throws -> Data {
    let object = arguments.objectValue ?? [:]
    let given = ["hex", "base64", "path"].filter { object[$0] != nil }
    guard given.count == 1, let text = object[given[0]]?.stringValue else {
      throw MCPToolError.invalidArguments(
        given.isEmpty
          ? "Give the input bytes as exactly one of hex, base64, or path."
          : "Give exactly one of hex, base64, or path, not \(given.joined(separator: " and ")).")
    }
    switch given[0] {
    case "hex": return try ByteText.bytes(fromHex: text, maximumBytes: limits.maximumInputBytes)
    case "base64":
      return try ByteText.bytes(fromBase64: text, maximumBytes: limits.maximumInputBytes)
    default: return try files.read(text, maximumBytes: limits.maximumInputBytes)
    }
  }

  /// The library's parser configuration for `policy`, with its input bound
  /// lowered to the server's input limit.
  public func decodingConfiguration(
    _ policy: MCPInputPolicy = .untrusted
  ) -> CBORLDDecodingConfiguration {
    var configuration: CBORLDDecodingConfiguration
    switch policy {
    case .untrusted: configuration = .untrustedCompatible
    case .untrustedDeterministic: configuration = .untrustedDeterministic
    case .permissive: configuration = .permissive
    }
    configuration.limits.maximumInputBytes = min(
      configuration.limits.maximumInputBytes, limits.maximumInputBytes)
    return configuration
  }

  /// Throws ``MCPToolError`` when the serialized size of an inline JSON
  /// argument exceeds ``MCPLimits/maximumInputBytes``.
  public func requireWithinInputLimit(_ value: JSONValue, name: String) throws {
    let count = try JSONText.data(value).count
    guard count <= limits.maximumInputBytes else {
      throw MCPToolError.resourceLimit(
        "\(name) is \(count) bytes of JSON; the server accepts at most \(limits.maximumInputBytes) bytes per input."
      )
    }
  }
}

// MARK: - Text forms

/// Compact JSON text that is safe to send as one line.
enum JSONText {
  /// Sorted keys, no insignificant whitespace, and no raw line separators.
  static func data(_ value: JSONValue) throws -> Data {
    let data: Data
    do {
      data = try value.data(outputFormatting: [.sortedKeys, .withoutEscapingSlashes])
    } catch {
      throw MCPToolError(
        code: MCPToolError.internalCode,
        message: "The result holds a number JSON cannot represent (NaN or an infinity).")
    }
    return escapingLineSeparators(data)
  }

  static func string(_ value: JSONValue) throws -> String {
    String(decoding: try data(value), as: UTF8.self)
  }

  /// JSON escapes U+000A itself. U+0085, U+2028, and U+2029 are legal inside
  /// JSON strings, but some line readers split on them, so they are escaped
  /// as well. They can only occur inside strings, where an escape is valid.
  static func escapingLineSeparators(_ data: Data) -> Data {
    guard data.contains(where: { $0 == 0xC2 || $0 == 0xE2 }) else { return data }
    let bytes = [UInt8](data)
    var output: [UInt8] = []
    output.reserveCapacity(bytes.count)
    var index = 0
    while index < bytes.count {
      let byte = bytes[index]
      if byte == 0xC2, index + 1 < bytes.count, bytes[index + 1] == 0x85 {
        output.append(contentsOf: Array("\\u0085".utf8))
        index += 2
      } else if byte == 0xE2, index + 2 < bytes.count, bytes[index + 1] == 0x80,
        bytes[index + 2] == 0xA8 || bytes[index + 2] == 0xA9
      {
        output.append(contentsOf: Array((bytes[index + 2] == 0xA8 ? "\\u2028" : "\\u2029").utf8))
        index += 3
      } else {
        output.append(byte)
        index += 1
      }
    }
    return Data(output)
  }
}

/// Hexadecimal and base64 conversion with size checks before allocation.
enum ByteText {
  static func bytes(fromHex text: String, maximumBytes: Int) throws -> Data {
    var digits: [UInt8] = []
    digits.reserveCapacity(min(text.utf8.count, 2 * maximumBytes + 2))
    for byte in text.utf8 {
      switch byte {
      case 0x20, 0x09, 0x0A, 0x0D: continue
      default: digits.append(byte)
      }
      guard digits.count <= 2 * maximumBytes + 2 else {
        throw MCPToolError.resourceLimit(
          "The hexadecimal input is longer than the server's input limit of \(maximumBytes) bytes."
        )
      }
    }
    var start = 0
    if digits.count >= 2, digits[0] == UInt8(ascii: "0"),
      digits[1] == UInt8(ascii: "x") || digits[1] == UInt8(ascii: "X")
    {
      start = 2
    }
    let count = digits.count - start
    guard count.isMultiple(of: 2) else {
      throw MCPToolError.invalidArguments("hex has an odd number of digits.")
    }
    guard count / 2 <= maximumBytes else {
      throw MCPToolError.resourceLimit(
        "The hexadecimal input is \(count / 2) bytes; the server accepts at most \(maximumBytes) bytes per input."
      )
    }
    var bytes = Data(capacity: count / 2)
    var index = start
    while index < digits.count {
      guard let high = nibble(digits[index]), let low = nibble(digits[index + 1]) else {
        throw MCPToolError.invalidArguments(
          "hex is not hexadecimal: found a character other than 0-9, a-f, or A-F at digit \(index - start)."
        )
      }
      bytes.append(high << 4 | low)
      index += 2
    }
    return bytes
  }

  static func bytes(fromBase64 text: String, maximumBytes: Int) throws -> Data {
    // Four characters carry three bytes, so anything longer cannot fit.
    let (quotient, remainder) = maximumBytes.quotientAndRemainder(dividingBy: 3)
    let maximumCharacters =
      quotient > (Int.max - 8) / 4 ? Int.max : 4 * (quotient + (remainder == 0 ? 0 : 1)) + 4
    var characters: [UInt8] = []
    characters.reserveCapacity(min(text.utf8.count, maximumCharacters))
    for byte in text.utf8 {
      switch byte {
      case 0x20, 0x09, 0x0A, 0x0D: continue
      case UInt8(ascii: "-"): characters.append(UInt8(ascii: "+"))
      case UInt8(ascii: "_"): characters.append(UInt8(ascii: "/"))
      default: characters.append(byte)
      }
      guard characters.count <= maximumCharacters else {
        throw MCPToolError.resourceLimit(
          "The base64 input is longer than the server's input limit of \(maximumBytes) bytes.")
      }
    }
    while let last = characters.last, last == UInt8(ascii: "=") { characters.removeLast() }
    guard characters.count % 4 != 1 else {
      throw MCPToolError.invalidArguments("base64 is not valid base64: its length is impossible.")
    }
    while !characters.count.isMultiple(of: 4) { characters.append(UInt8(ascii: "=")) }
    guard let bytes = Data(base64Encoded: Data(characters)) else {
      throw MCPToolError.invalidArguments(
        "base64 is not valid base64: found a character outside the alphabet.")
    }
    guard bytes.count <= maximumBytes else {
      throw MCPToolError.resourceLimit(
        "The base64 input is \(bytes.count) bytes; the server accepts at most \(maximumBytes) bytes per input."
      )
    }
    return bytes
  }

  static func hex(_ bytes: Data) -> String {
    let table = Array("0123456789abcdef".utf8)
    var output: [UInt8] = []
    output.reserveCapacity(bytes.count * 2)
    for byte in bytes {
      output.append(table[Int(byte >> 4)])
      output.append(table[Int(byte & 0x0F)])
    }
    return String(decoding: output, as: UTF8.self)
  }

  private static func nibble(_ character: UInt8) -> UInt8? {
    switch character {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): character - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): character - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A")...UInt8(ascii: "F"): character - UInt8(ascii: "A") + 10
    default: nil
    }
  }
}
