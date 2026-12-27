import CBORLD
import CBORLDCDDL
import CBORLDCOSE
import CBORLDDiagnostic
import Foundation

/// The commands that work on any CBOR, not only CBOR-LD: `diag`, `cddl`, and
/// `cose`.
extension CommandContext {
  /// `--untrusted` rejects duplicate map keys and indefinite lengths.
  private func itemLimits() -> CBORLDDecodingLimits {
    arguments.flag("untrusted") ? .strict : CBORLDDecodingLimits()
  }

  /// A file that holds CBOR either as bytes or as hexadecimal text. CBOR
  /// arrays, maps, and tags never start with a hexadecimal digit or space, so
  /// the two cannot be confused for the structures read this way.
  private func cborFile(_ path: String) throws -> Data {
    let data = try environment.readFile(path)
    let isHexText =
      !data.isEmpty
      && data.allSatisfy { byte in
        (0x30...0x39).contains(byte) || (0x41...0x46).contains(byte)
          || (0x61...0x66).contains(byte) || byte == 0x20 || byte == 0x0a || byte == 0x0d
          || byte == 0x09 || byte == 0x78
      }
    return isHexText ? try Self.bytes(fromHex: String(decoding: data, as: UTF8.self)) : data
  }

  // MARK: diag

  /// CBOR to diagnostic notation or an annotated hex dump, or with
  /// `--reverse` diagnostic notation to CBOR.
  func diag() throws -> Int32 {
    let sequence = arguments.flag("sequence")
    if arguments.flag("reverse") {
      for flag in ["pretty", "annotate", "offsets", "indicators"] where arguments.flag(flag) {
        throw UsageError("Option --\(flag) does not apply with --reverse.")
      }
      let text = String(decoding: try inputData(), as: UTF8.self)
      var bytes = Data()
      do {
        let items =
          sequence
          ? try CBORDiagnostic.parseSequence(text, limits: itemLimits())
          : [try CBORDiagnostic.parse(text, limits: itemLimits())]
        for item in items { bytes.append(try item.encoded()) }
      } catch let error as CBORDiagnostic.ParseError {
        environment.writeStandardError("error: \(error.code): \(error)\n")
        return 1
      }
      try emitBytes(bytes)
      return 0
    }

    let bytes = try inputBytes()
    if arguments.flag("annotate") {
      for flag in ["pretty", "indicators"] where arguments.flag(flag) {
        throw UsageError("Option --\(flag) does not apply with --annotate.")
      }
      try emitText(
        try CBORDiagnostic.annotatedHex(
          bytes, limits: itemLimits(),
          options: .init(showsOffsets: arguments.flag("offsets"), sequence: sequence)))
      return 0
    }
    guard !arguments.flag("offsets") else {
      throw UsageError("Option --offsets applies only with --annotate.")
    }
    var options = CBORDiagnostic.Options()
    options.layout = arguments.flag("pretty") ? .pretty(indent: 2) : .singleLine
    options.encodingIndicators = arguments.flag("indicators")
    options.sequence = sequence
    try emitText(
      try CBORDiagnostic.notation(forEncoded: bytes, limits: itemLimits(), options: options))
    return 0
  }

  // MARK: cddl

  private static func cddlErrorReport(_ error: CDDLValidationError) -> JSONValue {
    var report: [String: JSONValue] = [
      "kind": .string(error.kind.rawValue),
      "path": .string(error.path),
      "message": .string(error.message),
    ]
    if let rule = error.rule { report["rule"] = .string(rule) }
    return .object(report)
  }

  /// Validates CBOR against a CDDL schema. Exits with 1 when it does not
  /// match.
  func cddl() throws -> Int32 {
    guard let schemaPath = try arguments.value("schema") else {
      throw UsageError("Give the CDDL schema with --schema FILE.")
    }
    let source = String(decoding: try environment.readFile(schemaPath), as: UTF8.self)
    let schema: CDDLSchema
    do {
      schema = try CDDLSchema(source)
    } catch let error as CDDLParseError {
      environment.writeStandardError("error: \(schemaPath): \(error)\n")
      return 1
    }
    let rule = try arguments.value("rule")
    if let rule, !schema.hasRule(named: rule) {
      throw UsageError("The schema has no rule named \(rule).")
    }
    let limits = CDDLValidationLimits(embeddedDecodingLimits: itemLimits())
    let bytes = try inputBytes()
    let items =
      arguments.flag("sequence")
      ? try CBORItem.decodeSequence(bytes, limits: itemLimits())
      : [try CBORItem.decode(bytes, limits: itemLimits())]

    var allValid = true
    var reports: [JSONValue] = []
    var lines: [String] = []
    for (index, item) in items.enumerated() {
      let result = schema.validate(item, rule: rule, limits: limits)
      allValid = allValid && result.isValid
      // "no verdict" covers a limit reached, a CDDL feature this validator
      // lacks, and an unusable rule: the item was not shown to be wrong.
      let verdict = result.isValid ? "valid" : result.isConclusive ? "invalid" : "no verdict"
      let prefix = items.count > 1 ? "item \(index): " : ""
      lines.append(prefix + verdict)
      for error in result.errors {
        lines.append("  \(error.kind == .mismatch ? "" : "\(error.kind.rawValue): ")\(error)")
      }
      reports.append([
        "valid": .bool(result.isValid),
        "verdict": .string(verdict),
        "errors": .array(result.errors.map(Self.cddlErrorReport)),
      ])
    }
    if arguments.flag("json") {
      let report: JSONValue = [
        "valid": .bool(allValid),
        "rule": .string(rule ?? schema.rootRuleName),
        "items": .array(reports),
      ]
      try emitText(try jsonText(report))
    } else {
      try emitText(lines.joined(separator: "\n"))
    }
    return allValid ? 0 : 1
  }

  // MARK: cose

  /// Describes a COSE_Sign1 message and, with `--key`, verifies it. Exits
  /// with 1 when a requested check does not pass. COSE input is always read
  /// with the strict limits: no duplicate map keys or indefinite lengths.
  func cose() throws -> Int32 {
    let bytes = try inputBytes()
    let wantsClaims = arguments.flag("cwt")
    let message: COSESign1
    do {
      message =
        wantsClaims
        ? try CWT.decodeSign1(bytes, limits: .strict)
        : try COSESign1(decoding: bytes, limits: .strict)
    } catch let error as COSEError {
      environment.writeStandardError("error: \(error.code.rawValue): \(error.message)\n")
      return 1
    }
    let detachedPayload = try arguments.value("payload").map(environment.readFile)
    let externalAAD = try arguments.value("aad").map(environment.readFile) ?? Data()

    var report: [String: JSONValue] = [
      "structure": "COSE_Sign1",
      "tagged": .bool(message.isTagged),
      "protected": headerReport(message.headers.protected),
      "unprotected": headerReport(message.headers.unprotected),
      "signatureBytes": .integer(Int64(message.signature.count)),
    ]
    var lines = ["structure: COSE_Sign1 (\(message.isTagged ? "tagged" : "untagged"))"]
    if let algorithm = message.headers.algorithm {
      let bucket = message.headers.isAlgorithmProtected ? "protected" : "unprotected"
      report["algorithm"] = .string(algorithm.name)
      lines.append("algorithm: \(algorithm.name) (\(bucket))")
    } else {
      lines.append("algorithm: none")
    }
    if let keyIdentifier = message.headers.keyIdentifier {
      report["keyIdentifier"] = .string(Self.hex(keyIdentifier))
      lines.append("key id: \(CBORDiagnostic.notation(for: .bytes(keyIdentifier)))")
    }
    for (name, map) in [
      ("protected", message.headers.protected), ("unprotected", message.headers.unprotected),
    ] {
      lines.append(map.isEmpty ? "\(name): empty" : "\(name):")
      for entry in map.entries {
        lines.append("  \(entry.label): \(CBORDiagnostic.notation(for: entry.value))")
      }
    }
    if let payload = message.payload {
      report["payloadBytes"] = .integer(Int64(payload.count))
      lines.append("payload: \(payload.count) bytes")
    } else {
      report["payloadBytes"] = .null
      lines.append("payload: detached")
    }
    lines.append("signature: \(message.signature.count) bytes")

    var passed = true
    if let keyPath = try arguments.value("key") {
      let result: COSEVerificationResult
      do {
        let key = try verificationKey(at: keyPath, for: message)
        var options = COSEVerificationOptions()
        options.allowsUnprotectedAlgorithm = arguments.flag("allow-unprotected-alg")
        result = message.verify(
          key: key, externalAAD: externalAAD, detachedPayload: detachedPayload, options: options)
      } catch let error as COSEError {
        environment.writeStandardError("error: \(error.code.rawValue): \(error.message)\n")
        return 1
      }
      passed = passed && result.isVerified
      report["verification"] = .string(String(describing: result))
      report["verified"] = .bool(result.isVerified)
      lines.append("verification: \(result)")
    } else {
      for option in ["payload", "aad"] where try arguments.value(option) != nil {
        throw UsageError("Option --\(option) applies only with --key.")
      }
      guard !arguments.flag("allow-unprotected-alg") else {
        throw UsageError("Option --allow-unprotected-alg applies only with --key.")
      }
      lines.append("verification: not requested (no --key)")
    }

    if wantsClaims {
      guard let payload = message.payload ?? detachedPayload else {
        throw UsageError("--cwt needs the payload; give a detached one with --payload FILE.")
      }
      do {
        let claims = try CWTClaims(decoding: payload, limits: .strict)
        let validity = claims.validate()
        passed = passed && validity.isValid
        report["claims"] = .string(CBORDiagnostic.notation(for: claims.item))
        report["validity"] = .string(String(describing: validity))
        lines.append("claims: \(CBORDiagnostic.notation(for: claims.item))")
        lines.append("validity now: \(validity)")
      } catch let error as COSEError {
        environment.writeStandardError("error: \(error.code.rawValue): \(error.message)\n")
        return 1
      }
    }

    if arguments.flag("json") {
      try emitText(try jsonText(.object(report)))
    } else {
      try emitText(lines.joined(separator: "\n"))
    }
    return passed ? 0 : 1
  }

  private func headerReport(_ map: COSEHeaderMap) -> JSONValue {
    .object(
      Dictionary(
        map.entries.map {
          (String(describing: $0.label), .string(CBORDiagnostic.notation(for: $0.value)))
        },
        uniquingKeysWith: { first, _ in first }))
  }

  /// The key in a COSE_Key file, or the one key of a COSE_KeySet file whose
  /// `kid` is the message's.
  private func verificationKey(at path: String, for message: COSESign1) throws -> COSEKey {
    let bytes = try cborFile(path)
    let item = try CBORItem.decode(bytes, limits: .strict)
    guard case .array = item else { return try COSEKey(item) }
    let set = try COSEKeySet(decoding: bytes, limits: .strict)
    guard let keyIdentifier = message.headers.keyIdentifier else {
      throw UsageError(
        "\(path) is a COSE_KeySet, but the message has no key id to select a key with.")
    }
    let matches = set.keys(withIdentifier: keyIdentifier)
    guard matches.count == 1 else {
      throw UsageError(
        "\(path) holds \(matches.count) usable keys with the message's key id; give one COSE_Key.")
    }
    return matches[0]
  }
}
