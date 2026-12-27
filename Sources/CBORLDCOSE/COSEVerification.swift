import Foundation

/// The outcome of checking a signature.
///
/// "The signature is wrong" and "the signature could not be checked" are
/// different answers and are kept apart: only ``verified`` means the
/// signature was checked and holds.
public enum COSEVerificationResult: Sendable, Hashable, CustomStringConvertible {
  /// The signature was checked against the key and is valid.
  case verified
  /// The signature was checked against the key and is not valid for this
  /// message, key, and external data.
  case invalidSignature
  /// No signature check was made, for the given reason. The message must be
  /// treated as unverified.
  case notChecked(COSEVerificationIssue)

  /// `true` only for ``verified``.
  public var isVerified: Bool { self == .verified }

  public var description: String {
    switch self {
    case .verified: "verified"
    case .invalidSignature: "invalid signature"
    case .notChecked(let issue): "not checked: \(issue)"
    }
  }
}

/// Why a signature was not checked.
public enum COSEVerificationIssue: Sendable, Hashable, CustomStringConvertible {
  /// Neither bucket has an `alg` parameter.
  case missingAlgorithm
  /// `alg` is only in the unprotected bucket and
  /// ``COSEVerificationOptions/allowsUnprotectedAlgorithm`` is off.
  case algorithmNotProtected
  /// No implementation of the algorithm is available.
  case unsupportedAlgorithm(COSEAlgorithm)
  /// The key's type, curve, or `alg` restriction does not fit the algorithm.
  case keyAlgorithmMismatch(String)
  /// The key has a `key_ops` restriction that excludes the operation.
  case keyOperationNotPermitted(COSEKeyOperation)
  /// The key lacks the material the operation needs, or the cryptography
  /// provider rejected it (for example a point that is not on the curve).
  case keyRejected(String)
  /// The message has a detached payload and none was supplied.
  case missingDetachedPayload
  /// A detached payload was supplied for a message that carries its own.
  case unexpectedDetachedPayload
  /// `crit` lists labels the caller has not declared it understands.
  case unknownCriticalHeaders([COSELabel])
  /// The platform has no cryptography provider (CryptoKit is missing).
  case cryptographyUnavailable
  /// The signature input could not be built.
  case signatureInputUnavailable(String)

  public var description: String {
    switch self {
    case .missingAlgorithm:
      "the message has no alg header parameter"
    case .algorithmNotProtected:
      "alg is not in the protected header"
    case .unsupportedAlgorithm(let algorithm):
      "unsupported algorithm \(algorithm.name)"
    case .keyAlgorithmMismatch(let reason):
      "key and algorithm do not match: \(reason)"
    case .keyOperationNotPermitted(let operation):
      "the key's key_ops does not permit \(operation)"
    case .keyRejected(let reason):
      "key rejected: \(reason)"
    case .missingDetachedPayload:
      "the payload is detached and was not supplied"
    case .unexpectedDetachedPayload:
      "a detached payload was supplied but the message carries its own"
    case .unknownCriticalHeaders(let labels):
      "critical header parameters not understood: "
        + labels.map(\.description).joined(separator: ", ")
    case .cryptographyUnavailable:
      "no cryptography provider is available on this platform"
    case .signatureInputUnavailable(let reason):
      "the signature input could not be built: \(reason)"
    }
  }
}

/// What a caller accepts when verifying a message.
public struct COSEVerificationOptions: Sendable, Hashable {
  /// Labels of header parameters, beyond `alg`, `crit`, `content type`, and
  /// `kid`, that the caller processes itself. Verification is refused when
  /// `crit` lists a label outside this set (RFC 9052 section 3.1).
  public var understoodCriticalLabels: Set<COSELabel>
  /// Accept an `alg` that is only in the unprotected bucket. Off by default:
  /// RFC 9052 requires `alg` to be authenticated, so turn this on only when
  /// the algorithm is fixed by other means, such as the external data or a
  /// key with an `alg` restriction.
  public var allowsUnprotectedAlgorithm: Bool

  public init(
    understoodCriticalLabels: Set<COSELabel> = [],
    allowsUnprotectedAlgorithm: Bool = false
  ) {
    self.understoodCriticalLabels = understoodCriticalLabels
    self.allowsUnprotectedAlgorithm = allowsUnprotectedAlgorithm
  }

  /// The header parameters this module processes itself: `alg` (1),
  /// `crit` (2), `content type` (3), and `kid` (4).
  public static let builtInUnderstoodLabels: Set<COSELabel> = [1, 2, 3, 4]
}

/// Checks signatures for a key it holds.
///
/// The message layer builds the `Sig_structure` and hands over its encoding;
/// a verifier only answers whether `signature` is valid over those bytes
/// under `algorithm`. An implementation must return
/// ``COSEVerificationResult/notChecked(_:)`` rather than
/// ``COSEVerificationResult/invalidSignature`` whenever it did not actually
/// run the check: an algorithm it does not implement, a key that does not
/// fit, and so on.
public protocol COSEVerifier: Sendable {
  func verify(
    signature: Data,
    toBeSigned: Data,
    algorithm: COSEAlgorithm
  ) -> COSEVerificationResult
}

/// Produces signatures with a key it holds.
public protocol COSESigner: Sendable {
  /// The algorithm ``sign(_:)`` uses; it becomes the message's protected
  /// `alg`.
  var algorithm: COSEAlgorithm { get }

  /// The signature over the encoded `Sig_structure`, in the form RFC 9053
  /// defines for the algorithm.
  func sign(_ toBeSigned: Data) throws -> Data
}
