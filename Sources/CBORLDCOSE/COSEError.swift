import Foundation

/// A failure to decode or build a COSE or CWT structure.
///
/// Malformed CBOR is reported by the underlying decoder as a `CBORLDError`
/// (`ERR_NOT_CBOR` or `ERR_RESOURCE_LIMIT`); everything COSE specific is a
/// `COSEError`. The outcome of checking a signature is not an error: see
/// ``COSEVerificationResult``.
public struct COSEError: Error, Sendable, Hashable, CustomStringConvertible, LocalizedError {
  public enum Code: String, Sendable, Hashable, CaseIterable {
    /// A COSE structure this module does not implement: COSE_Sign,
    /// COSE_Mac, COSE_Mac0, COSE_Encrypt, COSE_Encrypt0, countersignatures,
    /// or a nested CWT.
    case unsupportedStructure = "ERR_COSE_UNSUPPORTED_STRUCTURE"
    /// A CBOR tag that is not the one the structure calls for.
    case unexpectedTag = "ERR_COSE_UNEXPECTED_TAG"
    /// The message is not the array RFC 9052 defines for its type.
    case malformedMessage = "ERR_COSE_MALFORMED_MESSAGE"
    /// A header bucket is not a map of labels, repeats a label, or gives a
    /// common header parameter the wrong type.
    case malformedHeader = "ERR_COSE_MALFORMED_HEADER"
    /// The same label is in the protected and the unprotected bucket.
    case duplicateHeaderLabel = "ERR_COSE_DUPLICATE_HEADER_LABEL"
    /// `crit` is outside the protected bucket or lists a label that is not
    /// in the protected bucket (RFC 9052 section 3.1).
    case invalidCriticalHeader = "ERR_COSE_INVALID_CRIT"
    /// A signature input was requested for a detached payload that was not
    /// supplied.
    case missingDetachedPayload = "ERR_COSE_MISSING_DETACHED_PAYLOAD"
    /// A detached payload was supplied for a message that carries its own.
    case unexpectedDetachedPayload = "ERR_COSE_UNEXPECTED_DETACHED_PAYLOAD"
    /// A COSE_Key is malformed or internally inconsistent.
    case invalidKey = "ERR_COSE_INVALID_KEY"
    /// A well-formed COSE_Key of a type, curve, or encoding this module
    /// does not implement.
    case unsupportedKey = "ERR_COSE_UNSUPPORTED_KEY"
    /// A COSE_KeySet is not a non-empty array.
    case invalidKeySet = "ERR_COSE_INVALID_KEY_SET"
    /// The key may not be used for the requested algorithm or operation.
    case keyNotUsable = "ERR_COSE_KEY_NOT_USABLE"
    /// The algorithm in the header differs from the signer's.
    case algorithmMismatch = "ERR_COSE_ALGORITHM_MISMATCH"
    /// No implementation of the algorithm is available.
    case unsupportedAlgorithm = "ERR_COSE_UNSUPPORTED_ALGORITHM"
    /// The platform has no cryptography provider (CryptoKit is missing).
    case cryptographyUnavailable = "ERR_COSE_CRYPTOGRAPHY_UNAVAILABLE"
    /// The cryptography provider failed to produce a signature.
    case signingFailed = "ERR_COSE_SIGNING_FAILED"
    /// A CWT claims set is not a map of claim keys or gives a registered
    /// claim the wrong type.
    case invalidClaims = "ERR_CWT_INVALID_CLAIMS"
  }

  public let code: Code
  public let message: String

  public init(code: Code, message: String) {
    self.code = code
    self.message = message
  }

  public var description: String { "\(code.rawValue): \(message)" }

  public var errorDescription: String? { message }
}

extension COSEError {
  static func unsupportedStructure(_ what: String) -> Self {
    .init(code: .unsupportedStructure, message: "Unsupported COSE structure: \(what).")
  }

  static func malformedMessage(_ message: String) -> Self {
    .init(code: .malformedMessage, message: message)
  }

  static func malformedHeader(_ message: String) -> Self {
    .init(code: .malformedHeader, message: message)
  }

  static func invalidKey(_ message: String) -> Self {
    .init(code: .invalidKey, message: message)
  }

  static func unsupportedKey(_ message: String) -> Self {
    .init(code: .unsupportedKey, message: message)
  }

  static func invalidClaims(_ message: String) -> Self {
    .init(code: .invalidClaims, message: message)
  }
}
