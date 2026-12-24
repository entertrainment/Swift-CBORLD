import CBORLD
import Foundation

/// A COSE_Sign1 message: one payload with one signature (RFC 9052
/// section 4.2).
///
/// ```swift
/// let message = try COSESign1(decoding: bytes)
/// switch message.verify(key: key) {
/// case .verified: use(message.payload)
/// case .invalidSignature: reject()
/// case .notChecked(let issue): report(issue)
/// }
/// ```
///
/// Decoding checks structure only. Nothing in a decoded message, the payload
/// and headers included, is authenticated until ``verify(with:externalAAD:detachedPayload:options:)``
/// returns ``COSEVerificationResult/verified``.
public struct COSESign1: Sendable, Hashable {
  /// The CBOR tag of a tagged COSE_Sign1.
  public static let tag: UInt64 = 18

  public let headers: COSEHeaders
  /// The payload, or `nil` when it is detached and travels separately.
  public let payload: Data?
  public let signature: Data
  /// Whether the message was decoded from, or is by default encoded as, its
  /// tagged form.
  public let isTagged: Bool

  /// Assembles a message from parts without checking the signature.
  public init(headers: COSEHeaders, payload: Data?, signature: Data, isTagged: Bool = true) {
    self.headers = headers
    self.payload = payload
    self.signature = signature
    self.isTagged = isTagged
  }

  /// Decodes a tagged or untagged COSE_Sign1.
  ///
  /// The input must be exactly one CBOR item: a four-element array of the
  /// protected header as a byte string, the unprotected header as a map, the
  /// payload as a byte string or `null`, and the signature as a byte string,
  /// optionally inside tag 18. Any other tag is refused, and the other COSE
  /// message types fail with ``COSEError/Code/unsupportedStructure``.
  ///
  /// `limits` bounds the outer item and the protected header alike. The
  /// default, `CBORLDDecodingLimits.strict`, also refuses indefinite-length
  /// items and duplicate map keys at any depth; a label repeated in a header
  /// bucket is refused whatever the limits say.
  public init(decoding data: Data, limits: CBORLDDecodingLimits = .strict) throws {
    try self.init(try CBORItem.decode(data, limits: limits), limits: limits)
  }

  /// Checks and wraps an already decoded item. `limits` applies to the
  /// protected header, which is decoded here.
  public init(_ item: CBORItem, limits: CBORLDDecodingLimits = .strict) throws {
    var body = item
    var isTagged = false
    if case .tagged(let tag, let content) = item {
      if let name = Self.unsupportedTags[tag] {
        throw COSEError.unsupportedStructure("\(name) (tag \(tag))")
      }
      guard tag == Self.tag else {
        throw COSEError(
          code: .unexpectedTag,
          message: "Expected a COSE_Sign1, tagged 18 or untagged, but found tag \(tag).")
      }
      isTagged = true
      body = content
    }
    if case .tagged(let tag, _) = body {
      throw COSEError(
        code: .unexpectedTag,
        message: "Unexpected tag \(tag) inside the COSE_Sign1 tag.")
    }
    guard case .array(let fields) = body else {
      throw COSEError.malformedMessage("A COSE_Sign1 must be a CBOR array.")
    }
    guard fields.count == 4 else {
      if let name = Self.untaggedLookalike(fields) {
        throw COSEError.unsupportedStructure("the array has the shape of an untagged \(name)")
      }
      throw COSEError.malformedMessage(
        "A COSE_Sign1 must be an array of 4 elements; found \(fields.count).")
    }
    guard case .bytes(let protectedBytes) = fields[0] else {
      throw COSEError.malformedMessage(
        "The protected header (element 0) must be a byte string.")
    }
    guard case .map = fields[1] else {
      throw COSEError.malformedMessage("The unprotected header (element 1) must be a map.")
    }
    let payload: Data?
    switch fields[2] {
    case .bytes(let bytes): payload = bytes
    case .null: payload = nil
    default:
      throw COSEError.malformedMessage("The payload (element 2) must be a byte string or null.")
    }
    guard case .bytes(let signature) = fields[3] else {
      if case .array = fields[3] {
        // COSE_Sign carries an array of COSE_Signature here and COSE_Encrypt
        // an array of recipients.
        throw COSEError.unsupportedStructure(
          "the array has the shape of an untagged COSE_Sign or COSE_Encrypt")
      }
      throw COSEError.malformedMessage("The signature (element 3) must be a byte string.")
    }
    self.headers = try COSEHeaders(
      protectedBytes: protectedBytes,
      unprotected: try COSEHeaderMap(fields[1]),
      limits: limits)
    self.payload = payload
    self.signature = signature
    self.isTagged = isTagged
  }

  /// Tags of COSE structures this module refuses to parse: the RFC 9052
  /// Table 1 messages other than COSE_Sign1, and the RFC 9338 standalone
  /// countersignature.
  private static let unsupportedTags: [UInt64: String] = [
    98: "COSE_Sign",
    96: "COSE_Encrypt",
    16: "COSE_Encrypt0",
    97: "COSE_Mac",
    17: "COSE_Mac0",
    19: "COSE_Countersignature",
  ]

  /// Names the untagged message type an array of the wrong length looks
  /// like, so that the caller is told it is unsupported instead of malformed.
  private static func untaggedLookalike(_ fields: [CBORItem]) -> String? {
    guard fields.count == 3 || fields.count == 5 else { return nil }
    guard case .bytes = fields[0], case .map = fields[1] else { return nil }
    switch fields[2] {
    case .bytes, .null: break
    default: return nil
    }
    if fields.count == 3 { return "COSE_Encrypt0" }
    guard case .bytes = fields[3], case .array = fields[4] else { return nil }
    return "COSE_Mac"
  }
}

// MARK: - Encoding

extension COSESign1 {
  /// The message as a CBOR item, inside tag 18 when `tagged` is true.
  public func item(tagged: Bool) -> CBORItem {
    let body: CBORItem = .array([
      .bytes(headers.protectedBytes),
      headers.unprotected.item,
      payload.map(CBORItem.bytes) ?? .null,
      .bytes(signature),
    ])
    return tagged ? .tagged(Self.tag, body) : body
  }

  /// The encoded message, tagged as ``isTagged`` says unless `tagged`
  /// overrides it. The protected header is written as the exact bytes in
  /// ``COSEHeaders/protectedBytes``, so a decoded message keeps its
  /// signature through a re-encode.
  public func encoded(tagged: Bool? = nil) throws -> Data {
    try item(tagged: tagged ?? isTagged).encoded(.preserving)
  }
}

// MARK: - Signature input

extension COSESign1 {
  /// The bytes a COSE_Sign1 signature is computed over: the encoding of
  /// `Sig_structure = ["Signature1", body_protected, external_aad, payload]`
  /// (RFC 9052 section 4.4), with definite lengths in their shortest form as
  /// section 9 requires.
  public static func signatureInput(
    protectedBytes: Data,
    externalAAD: Data,
    payload: Data
  ) throws -> Data {
    let structure: CBORItem = .array([
      .text("Signature1"),
      .bytes(protectedBytes),
      .bytes(externalAAD),
      .bytes(payload),
    ])
    return try structure.encoded(.deterministic)
  }

  /// The bytes this message's signature covers.
  ///
  /// `externalAAD` is the application's externally supplied data, empty when
  /// there is none. Pass `detachedPayload` if and only if ``payload`` is
  /// `nil`; a missing or surplus payload is an error rather than a guess.
  public func signatureInput(
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil
  ) throws -> Data {
    let content: Data
    switch (payload, detachedPayload) {
    case (.some(let embedded), .none):
      content = embedded
    case (.none, .some(let detached)):
      content = detached
    case (.none, .none):
      throw COSEError(
        code: .missingDetachedPayload,
        message: "The payload is detached and was not supplied.")
    case (.some, .some):
      throw COSEError(
        code: .unexpectedDetachedPayload,
        message: "A detached payload was supplied but the message carries its own.")
    }
    return try Self.signatureInput(
      protectedBytes: headers.protectedBytesForSignature,
      externalAAD: externalAAD,
      payload: content)
  }
}

// MARK: - Verification

extension COSESign1 {
  /// Checks the signature with `verifier`.
  ///
  /// Before the verifier is consulted the message must pass these checks,
  /// each of which ends in ``COSEVerificationResult/notChecked(_:)``:
  ///
  /// - every label in `crit` is one this module processes or one listed in
  ///   `options.understoodCriticalLabels`;
  /// - `alg` is present, and in the protected bucket unless
  ///   `options.allowsUnprotectedAlgorithm` is set;
  /// - `detachedPayload` is supplied exactly when the payload is detached.
  ///
  /// `externalAAD` must be the same bytes the signer used; a difference
  /// shows up as ``COSEVerificationResult/invalidSignature``.
  public func verify(
    with verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    options: COSEVerificationOptions = COSEVerificationOptions()
  ) -> COSEVerificationResult {
    if let critical = headers.critical {
      let understood = COSEVerificationOptions.builtInUnderstoodLabels
        .union(options.understoodCriticalLabels)
      let unknown = critical.filter { !understood.contains($0) }
      guard unknown.isEmpty else { return .notChecked(.unknownCriticalHeaders(unknown)) }
    }
    guard let algorithm = headers.algorithm else { return .notChecked(.missingAlgorithm) }
    guard headers.isAlgorithmProtected || options.allowsUnprotectedAlgorithm else {
      return .notChecked(.algorithmNotProtected)
    }
    let toBeSigned: Data
    do {
      toBeSigned = try signatureInput(externalAAD: externalAAD, detachedPayload: detachedPayload)
    } catch let error as COSEError where error.code == .missingDetachedPayload {
      return .notChecked(.missingDetachedPayload)
    } catch let error as COSEError where error.code == .unexpectedDetachedPayload {
      return .notChecked(.unexpectedDetachedPayload)
    } catch {
      return .notChecked(.signatureInputUnavailable(String(describing: error)))
    }
    return verifier.verify(signature: signature, toBeSigned: toBeSigned, algorithm: algorithm)
  }
}

// MARK: - Signing

extension COSESign1 {
  /// Signs `payload` and returns the message.
  ///
  /// The signer's algorithm is written to the protected bucket as `alg`. If
  /// `protected` already has an `alg` it must be the signer's. With
  /// `detached` set the returned message has a `nil` payload and the caller
  /// transports `payload` separately.
  public static func sign(
    payload: Data,
    detached: Bool = false,
    protected: COSEHeaderMap = COSEHeaderMap(),
    unprotected: COSEHeaderMap = COSEHeaderMap(),
    externalAAD: Data = Data(),
    tagged: Bool = true,
    signer: some COSESigner
  ) throws -> COSESign1 {
    if let declared = protected.algorithm, declared != signer.algorithm {
      throw COSEError(
        code: .algorithmMismatch,
        message:
          "The protected header names \(declared.name) but the signer uses \(signer.algorithm.name)."
      )
    }
    let headers = try COSEHeaders(
      protected: protected.settingAlgorithm(signer.algorithm),
      unprotected: unprotected)
    let toBeSigned = try signatureInput(
      protectedBytes: headers.protectedBytesForSignature,
      externalAAD: externalAAD,
      payload: payload)
    return COSESign1(
      headers: headers,
      payload: detached ? nil : payload,
      signature: try signer.sign(toBeSigned),
      isTagged: tagged)
  }
}
