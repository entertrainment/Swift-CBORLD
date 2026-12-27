import CBORLD
import CBORLDCDDL
import CBORLDCOSE
import CBORLDDiagnostic
import Foundation

/// Tools for any CBOR, not only CBOR-LD: diagnostic notation, CDDL
/// validation, and COSE_Sign1 inspection and verification.
///
/// Like ``CBORLDTools``, every tool is read-only and offline.
public enum CBORToolkitTools {
  /// The three tools, in the order `tools/list` reports them.
  public static let all: [any MCPTool] = [DiagnoseTool(), CDDLValidateTool(), COSESign1Tool()]

  static func closedSchema(_ properties: [String: JSONValue], required: [String] = [])
    -> JSONValue
  {
    var schema: [String: JSONValue] = [
      "type": "object", "properties": .object(properties), "additionalProperties": false,
    ]
    if !required.isEmpty { schema["required"] = .array(required.map(JSONValue.string)) }
    return .object(schema)
  }

  /// `untrusted` (default) rejects duplicate map keys and indefinite lengths.
  static func limits(_ arguments: [String: JSONValue], context: MCPToolContext)
    -> CBORLDDecodingLimits
  {
    context.decodingConfiguration(CBORLDTools.policy(arguments)).limits
  }

  static let policyProperty: JSONValue = [
    "type": "string",
    "enum": ["untrusted", "permissive"],
    "description":
      "untrusted (default) rejects duplicate map keys and indefinite-length items; permissive accepts them.",
  ]
}

// MARK: - cbor_diagnose

struct DiagnoseTool: MCPTool {
  let name = "cbor_diagnose"
  let title: String? = "Show CBOR as diagnostic notation"
  let annotations: MCPToolAnnotations? = .readOnly(title: "Show CBOR as diagnostic notation")

  let description = """
    Renders any well-formed CBOR (RFC 8949) as text for a person or model to read. format "notation" (default) gives RFC 8949 diagnostic notation, for example {"a": 1, "b": h'0102'}; it shows indefinite-length framing, and with indicators true also marks integers, lengths, and floats that are not in their shortest encoding. format "annotated-hex" gives a commented hex dump, one data item head per line with its byte offset, which is the view to use when you need to know which bytes encode which value. Use cbor_decode instead when you need a JSON tree to process, and cborld_decode for a CBOR-LD document's JSON-LD.

    \(CBORLDTools.byteInputNotice)

    The result is {"text": …, "byteCount": n}. \(CBORLDTools.limitsNotice) \(CBORLDTools.failureNotice)

    \(CBORLDTools.dataNotice)
    """

  let inputSchema: JSONValue = CBORToolkitTools.closedSchema(
    MCPToolContext.byteInputProperties("The CBOR bytes").merging(
      [
        "format": [
          "type": "string",
          "enum": ["notation", "annotated-hex"],
          "description": "notation (default) or annotated-hex.",
        ],
        "pretty": [
          "type": "boolean",
          "description": "Indent nested arrays and maps in notation. Default false.",
        ],
        "indicators": [
          "type": "boolean",
          "description": "Mark non-shortest encodings in notation. Default false.",
        ],
        "sequence": [
          "type": "boolean",
          "description":
            "Read a CBOR sequence (zero or more concatenated items) instead of exactly one item. Default false.",
        ],
        "policy": CBORToolkitTools.policyProperty,
      ], uniquingKeysWith: { first, _ in first }))

  func call(_ arguments: JSONValue, context: MCPToolContext) async throws -> MCPToolResult {
    let values = arguments.objectValue ?? [:]
    let bytes = try context.bytes(from: arguments)
    let limits = CBORToolkitTools.limits(values, context: context)
    let sequence = values["sequence"] == .bool(true)
    let text: String
    if values["format"]?.stringValue == "annotated-hex" {
      text = try CBORDiagnostic.annotatedHex(
        bytes, limits: limits, options: .init(showsOffsets: true, sequence: sequence))
    } else {
      var options = CBORDiagnostic.Options()
      options.layout = values["pretty"] == .bool(true) ? .pretty(indent: 2) : .singleLine
      options.encodingIndicators = values["indicators"] == .bool(true)
      options.sequence = sequence
      text = try CBORDiagnostic.notation(forEncoded: bytes, limits: limits, options: options)
    }
    return try .json(["text": .string(text), "byteCount": .integer(Int64(bytes.count))])
  }
}

// MARK: - cddl_validate

struct CDDLValidateTool: MCPTool {
  let name = "cddl_validate"
  let title: String? = "Validate CBOR against a CDDL schema"
  let annotations: MCPToolAnnotations? = .readOnly(title: "Validate CBOR against a CDDL schema")

  let description = """
    Checks whether a CBOR data item matches a CDDL schema (RFC 8610) and lists each mismatch with its position in the item. Pass the schema text in schema; rule names the rule to match and defaults to the schema's first rule. Use it to confirm that bytes have the structure a protocol specifies, or to find which field is wrong.

    The result is {"valid": bool, "verdict": "valid" | "invalid" | "no verdict", "rule": name, "errors": [{"kind", "path", "message", "rule"}, …]}. path is a JSON Pointer into the item, empty for the root. A mismatch is a normal result with valid false, not a failure. "no verdict" means validation stopped before deciding, because a work limit was reached, the schema uses a CDDL feature this implementation does not support, or the rule cannot be matched against an item; the errors say which, and the item is never reported as valid. A schema that does not parse is a failure.

    The .regexp control is off unless allowRegexp is true, because a regular expression has no time limit: turn it on only for a schema you trust. Patterns are run by ICU, which differs from the XSD syntax CDDL specifies in a few places, such as ^ and $.

    \(CBORLDTools.byteInputNotice)

    \(CBORLDTools.limitsNotice) \(CBORLDTools.failureNotice)

    \(CBORLDTools.dataNotice)
    """

  let inputSchema: JSONValue = CBORToolkitTools.closedSchema(
    MCPToolContext.byteInputProperties("The CBOR bytes").merging(
      [
        "schema": ["type": "string", "description": "The CDDL schema text."],
        "rule": [
          "type": "string",
          "description": "The rule to validate against. Default: the schema's first rule.",
        ],
        "allowRegexp": [
          "type": "boolean",
          "description": "Evaluate .regexp controls. Default false.",
        ],
        "policy": CBORToolkitTools.policyProperty,
      ], uniquingKeysWith: { first, _ in first }),
    required: ["schema"])

  /// Enough for items of a few hundred thousand nodes, and low enough that a
  /// schema built to backtrack ends in seconds.
  static let maximumSteps = 1_000_000

  func call(_ arguments: JSONValue, context: MCPToolContext) async throws -> MCPToolResult {
    let values = arguments.objectValue ?? [:]
    guard let source = values["schema"]?.stringValue else {
      throw MCPToolError.invalidArguments("schema must be the CDDL text.")
    }
    try context.requireWithinInputLimit(.string(source), name: "schema")
    let schema: CDDLSchema
    do {
      schema = try CDDLSchema(source)
    } catch let error as CDDLParseError {
      throw MCPToolError(code: "ERR_CDDL_SYNTAX", message: String(describing: error))
    }
    let rule = values["rule"]?.stringValue
    if let rule, !schema.hasRule(named: rule) {
      throw MCPToolError.invalidArguments("The schema has no rule named \(rule).")
    }
    let decodingLimits = CBORToolkitTools.limits(values, context: context)
    let item = try CBORItem.decode(try context.bytes(from: arguments), limits: decodingLimits)
    let result = schema.validate(
      item, rule: rule,
      limits: CDDLValidationLimits(
        maximumSteps: Self.maximumSteps,
        embeddedDecodingLimits: decodingLimits,
        allowsRegularExpressions: values["allowRegexp"] == .bool(true)))
    return try .json([
      "valid": .bool(result.isValid),
      "verdict": .string(
        result.isValid ? "valid" : result.isConclusive ? "invalid" : "no verdict"),
      "rule": .string(rule ?? schema.rootRuleName),
      "errors": .array(
        result.errors.map { error in
          var report: [String: JSONValue] = [
            "kind": .string(error.kind.rawValue),
            "path": .string(error.path),
            "message": .string(error.message),
          ]
          if let rule = error.rule { report["rule"] = .string(rule) }
          return .object(report)
        }),
    ])
  }
}

// MARK: - cose_sign1

struct COSESign1Tool: MCPTool {
  let name = "cose_sign1"
  let title: String? = "Inspect or verify a COSE_Sign1 message"
  let annotations: MCPToolAnnotations? = .readOnly(
    title: "Inspect or verify a COSE_Sign1 message")

  let description = """
    Describes a COSE_Sign1 signed message (RFC 9052): its protected and unprotected headers, algorithm, key id, and payload and signature sizes. With keyHex, a COSE_Key as hexadecimal CBOR, it also checks the signature. Set cwt true for a CBOR Web Token (RFC 8392) to list its claims and check exp and nbf against the server's clock.

    The result has "verification", one of: "not requested"; "verified"; "invalid signature"; or "not checked: reason" when the signature could not be evaluated (unsupported algorithm, key that does not fit the algorithm, unknown critical header, missing detached payload). Only "verified" means the signature is good, and it means the message matches the key you supplied, not that the key belongs to anyone in particular. Supported algorithms: ES256, ES384, ES512, and EdDSA with Ed25519, on Apple platforms. Other COSE structures (COSE_Sign, COSE_Mac0, COSE_Encrypt0, and so on) are a failure.

    Header values and claims are shown in CBOR diagnostic notation. Duplicate map keys and indefinite-length items are always rejected. \(CBORLDTools.byteInputNotice)

    \(CBORLDTools.limitsNotice) \(CBORLDTools.failureNotice)

    \(CBORLDTools.dataNotice)
    """

  let inputSchema: JSONValue = CBORToolkitTools.closedSchema(
    MCPToolContext.byteInputProperties("The COSE_Sign1 message").merging(
      [
        "keyHex": [
          "type": "string",
          "description":
            "A COSE_Key (a CBOR map) as hexadecimal text, to verify the signature with. Public keys only are needed.",
        ],
        "detachedPayloadHex": [
          "type": "string",
          "description": "The payload as hexadecimal text, when the message carries nil.",
        ],
        "externalAADHex": [
          "type": "string",
          "description": "Externally supplied authenticated data as hexadecimal text.",
        ],
        "cwt": [
          "type": "boolean",
          "description":
            "Read the payload as CWT claims and check its validity period. Default false.",
        ],
      ], uniquingKeysWith: { first, _ in first }))

  private func bytes(
    _ name: String, in values: [String: JSONValue], context: MCPToolContext
  ) throws -> Data? {
    guard let value = values[name] else { return nil }
    guard let text = value.stringValue else {
      throw MCPToolError.invalidArguments("\(name) must be hexadecimal text.")
    }
    return try ByteText.bytes(fromHex: text, maximumBytes: context.limits.maximumInputBytes)
  }

  private func headers(_ map: COSEHeaderMap) -> JSONValue {
    .array(
      map.entries.map {
        [
          "label": .string(String(describing: $0.label)),
          "value": .string(CBORDiagnostic.notation(for: $0.value)),
        ]
      })
  }

  func call(_ arguments: JSONValue, context: MCPToolContext) async throws -> MCPToolResult {
    let values = arguments.objectValue ?? [:]
    let wantsClaims = values["cwt"] == .bool(true)
    do {
      let input = try context.bytes(from: arguments)
      let message =
        wantsClaims ? try CWT.decodeSign1(input) : try COSESign1(decoding: input)
      let detachedPayload = try bytes("detachedPayloadHex", in: values, context: context)
      let externalAAD = try bytes("externalAADHex", in: values, context: context) ?? Data()

      var result: [String: JSONValue] = [
        "structure": "COSE_Sign1",
        "tagged": .bool(message.isTagged),
        "protected": headers(message.headers.protected),
        "unprotected": headers(message.headers.unprotected),
        "algorithm": message.headers.algorithm.map { .string($0.name) } ?? .null,
        "algorithmIsProtected": .bool(message.headers.isAlgorithmProtected),
        "keyIdentifierHex": message.headers.keyIdentifier.map { .string(ByteText.hex($0)) }
          ?? .null,
        "payloadBytes": message.payload.map { .integer(Int64($0.count)) } ?? .null,
        "payloadIsDetached": .bool(message.payload == nil),
        "signatureBytes": .integer(Int64(message.signature.count)),
        "verification": "not requested",
        "verified": false,
      ]
      if let keyBytes = try bytes("keyHex", in: values, context: context) {
        let verification = message.verify(
          key: try COSEKey(decoding: keyBytes), externalAAD: externalAAD,
          detachedPayload: detachedPayload)
        result["verification"] = .string(String(describing: verification))
        result["verified"] = .bool(verification.isVerified)
      }
      if wantsClaims {
        guard let payload = message.payload ?? detachedPayload else {
          throw MCPToolError.invalidArguments(
            "cwt needs the payload; give a detached one in detachedPayloadHex.")
        }
        let claims = try CWTClaims(decoding: payload)
        result["claims"] = .string(CBORDiagnostic.notation(for: claims.item))
        result["validity"] = .string(String(describing: claims.validate()))
      }
      return try .json(.object(result))
    } catch let error as COSEError {
      throw MCPToolError(code: error.code.rawValue, message: error.message)
    }
  }
}
