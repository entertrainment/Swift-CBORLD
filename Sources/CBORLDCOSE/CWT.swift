import CBORLD
import Foundation

/// Entry points for CBOR Web Tokens (RFC 8392) carried in a COSE_Sign1.
public enum CWT {
  /// The CWT CBOR tag (RFC 8392 section 6).
  public static let tag: UInt64 = 61

  /// Decodes a signed CWT: a COSE_Sign1, optionally inside the CWT tag 61.
  ///
  /// As RFC 8392 section 7.2 requires, a CWT tag must be followed by a COSE
  /// tag, so `61(18([...]))` is accepted and `61([...])` is not. MACed and
  /// encrypted CWTs fail with ``COSEError/Code/unsupportedStructure``.
  ///
  /// The result is unverified. Check its signature, then read the claims
  /// with ``CWTClaims/init(decoding:limits:)`` from its payload.
  public static func decodeSign1(
    _ data: Data,
    limits: CBORLDDecodingLimits = .strict
  ) throws -> COSESign1 {
    let item = try CBORItem.decode(data, limits: limits)
    guard case .tagged(tag, let content) = item else {
      return try COSESign1(item, limits: limits)
    }
    guard case .tagged = content else {
      throw COSEError(
        code: .unexpectedTag,
        message: "The CWT tag 61 must be followed by a COSE tag.")
    }
    return try COSESign1(content, limits: limits)
  }
}

/// A CWT claims set (RFC 8392 section 3).
///
/// The registered claims are typed; every claim, registered or not, is
/// available through ``subscript(_:)``. Claims this module does not know are
/// kept and otherwise ignored, as the RFC requires.
///
/// Decoding a claims set says nothing about who made the claims. Decode it
/// from the payload of a message only after that message verified.
public struct CWTClaims: Sendable, Hashable {
  /// `iss` (1).
  public let issuer: String?
  /// `sub` (2).
  public let subject: String?
  /// `aud` (3): one audience or, as RFC 7519 allows, several.
  public let audience: [String]?
  /// `exp` (4).
  public let expiration: Date?
  /// `nbf` (5).
  public let notBefore: Date?
  /// `iat` (6).
  public let issuedAt: Date?
  /// `cti` (7).
  public let cwtID: Data?

  private let storage: COSELabelEntries

  /// Decodes a claims set from a message payload.
  public init(decoding payload: Data, limits: CBORLDDecodingLimits = .strict) throws {
    try self.init(try CBORItem.decode(payload, limits: limits))
  }

  /// Checks and wraps an already decoded claims set.
  ///
  /// The item must be a map keyed by integers or text strings without
  /// repeats. Registered claims must have the types of RFC 8392 section 4
  /// and no tag (section 5); `exp`, `nbf`, and `iat` may be integers or
  /// finite floating-point numbers.
  public init(_ item: CBORItem) throws {
    if case .tagged(let tag, _) = item {
      if [16, 17, 18, 96, 97, 98, CWT.tag].contains(tag) {
        throw COSEError.unsupportedStructure("nested CWT (payload tagged \(tag))")
      }
      throw COSEError.invalidClaims("A CWT claims set must be an untagged CBOR map.")
    }
    let storage = try COSELabelEntries(map: item, what: "CWT claims set", code: .invalidClaims)

    func text(_ key: COSELabel, _ name: String) throws -> String? {
      guard let value = storage[key] else { return nil }
      guard case .text(let string) = value else {
        throw COSEError.invalidClaims("\(name) (claim \(key)) must be a text string.")
      }
      return string
    }

    func date(_ key: COSELabel, _ name: String) throws -> Date? {
      guard let value = storage[key] else { return nil }
      let seconds: Double
      switch value {
      case .unsigned(let unsigned):
        seconds = Double(unsigned)
      case .negative(let argument):
        seconds = -1 - Double(argument)
      case .float(let float) where float.value.isFinite:
        seconds = float.value
      default:
        throw COSEError.invalidClaims(
          "\(name) (claim \(key)) must be an untagged integer or finite floating-point number.")
      }
      return Date(timeIntervalSince1970: seconds)
    }

    issuer = try text(1, "iss")
    subject = try text(2, "sub")
    switch storage[3] {
    case .none:
      audience = nil
    case .text(let single):
      audience = [single]
    case .array(let items):
      var values: [String] = []
      for item in items {
        guard case .text(let value) = item else {
          throw COSEError.invalidClaims("aud (claim 3) must hold text strings.")
        }
        values.append(value)
      }
      audience = values
    default:
      throw COSEError.invalidClaims(
        "aud (claim 3) must be a text string or an array of text strings.")
    }
    expiration = try date(4, "exp")
    notBefore = try date(5, "nbf")
    issuedAt = try date(6, "iat")
    if let value = storage[7] {
      guard case .bytes(let bytes) = value else {
        throw COSEError.invalidClaims("cti (claim 7) must be a byte string.")
      }
      cwtID = bytes
    } else {
      cwtID = nil
    }
    self.storage = storage
  }

  /// The keys of every claim in the set, in encoded order.
  public var claimKeys: [COSELabel] { storage.labels }

  /// The raw value of any claim, registered or not.
  public subscript(key: COSELabel) -> CBORItem? { storage[key] }

  /// The claims set as a CBOR map.
  public var item: CBORItem { storage.item }

  /// Whether the token is inside its validity window at `now`.
  ///
  /// As in RFC 7519, the token is expired when `now` is not before `exp`,
  /// and not yet valid when `now` is before `nbf`. `leeway`, in seconds,
  /// widens the window at both ends to allow for clock skew. A claim that is
  /// absent is not checked; requiring claims is the application's decision.
  /// `iat` is never checked.
  public func validate(at now: Date = Date(), leeway: TimeInterval = 0) -> CWTValidity {
    let instant = now.timeIntervalSince1970
    if let expiration {
      // Written so that a NaN on either side reads as expired.
      guard instant < expiration.timeIntervalSince1970 + leeway else {
        return .expired(expiration: expiration)
      }
    }
    if let notBefore {
      guard instant >= notBefore.timeIntervalSince1970 - leeway else {
        return .notYetValid(notBefore: notBefore)
      }
    }
    return .valid
  }
}

/// Where a moment falls relative to a CWT's `exp` and `nbf` claims.
public enum CWTValidity: Sendable, Hashable, CustomStringConvertible {
  /// Inside the validity window.
  case valid
  /// At or after `exp`.
  case expired(expiration: Date)
  /// Before `nbf`.
  case notYetValid(notBefore: Date)

  /// `true` only for ``valid``.
  public var isValid: Bool { self == .valid }

  public var description: String {
    switch self {
    case .valid: "valid"
    case .expired(let expiration):
      "expired at \(expiration.timeIntervalSince1970)"
    case .notYetValid(let notBefore):
      "not valid before \(notBefore.timeIntervalSince1970)"
    }
  }
}
