import Foundation

#if canImport(CryptoKit)
  import CryptoKit

  /// Verifies ES256, ES384, ES512, and EdDSA (Ed25519) signatures for one
  /// ``COSEKey`` with CryptoKit.
  ///
  /// The key must pass ``COSEKey/usageIssue(for:operation:)`` for the
  /// message's algorithm, and an EC2 public key must be a point on its
  /// curve; otherwise the result is
  /// ``COSEVerificationResult/notChecked(_:)``. ECDSA signatures are the
  /// fixed-length `r || s` of RFC 9053 section 2.1 (64, 96, or 132 bytes)
  /// and Ed25519 signatures are 64 bytes; a signature of any other length
  /// is invalid.
  public struct CryptoKitCOSEVerifier: COSEVerifier {
    public let key: COSEKey

    public init(key: COSEKey) {
      self.key = key
    }

    public func verify(
      signature: Data,
      toBeSigned: Data,
      algorithm: COSEAlgorithm
    ) -> COSEVerificationResult {
      if let issue = key.usageIssue(for: algorithm, operation: .verify) {
        return .notChecked(issue)
      }
      do {
        switch key.curve {
        case .p256:
          let publicKey = try CryptoKitKeys.p256PublicKey(key)
          guard signature.count == 2 * key.curve.fieldLength,
            let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
          else { return .invalidSignature }
          return publicKey.isValidSignature(parsed, for: toBeSigned) ? .verified : .invalidSignature
        case .p384:
          let publicKey = try CryptoKitKeys.p384PublicKey(key)
          guard signature.count == 2 * key.curve.fieldLength,
            let parsed = try? P384.Signing.ECDSASignature(rawRepresentation: signature)
          else { return .invalidSignature }
          return publicKey.isValidSignature(parsed, for: toBeSigned) ? .verified : .invalidSignature
        case .p521:
          let publicKey = try CryptoKitKeys.p521PublicKey(key)
          guard signature.count == 2 * key.curve.fieldLength,
            let parsed = try? P521.Signing.ECDSASignature(rawRepresentation: signature)
          else { return .invalidSignature }
          return publicKey.isValidSignature(parsed, for: toBeSigned) ? .verified : .invalidSignature
        case .ed25519:
          let publicKey = try CryptoKitKeys.ed25519PublicKey(key)
          guard signature.count == 64 else { return .invalidSignature }
          return publicKey.isValidSignature(signature, for: toBeSigned)
            ? .verified : .invalidSignature
        }
      } catch let rejection as CryptoKitKeys.Rejection {
        return .notChecked(.keyRejected(rejection.reason))
      } catch {
        return .notChecked(.keyRejected("the cryptography provider rejected the key"))
      }
    }
  }

  /// Signs with ES256, ES384, ES512, or EdDSA (Ed25519) using the private
  /// part of one ``COSEKey`` and CryptoKit.
  public struct CryptoKitCOSESigner: COSESigner {
    public let algorithm: COSEAlgorithm
    private let key: COSEKey

    /// Fails with ``COSEError/Code/keyNotUsable`` when the key has no private
    /// part or may not be used to sign with the algorithm
    /// (``COSEKey/usageIssue(for:operation:)``), and with
    /// ``COSEError/Code/invalidKey`` when CryptoKit rejects the private key or
    /// the key carries a public part that does not belong to it.
    ///
    /// `algorithm` defaults to the key's `alg`, or else to the algorithm
    /// this package pairs with the key's curve.
    public init(key: COSEKey, algorithm: COSEAlgorithm? = nil) throws {
      let algorithm = algorithm ?? key.algorithm ?? key.curve.signatureAlgorithm
      if let issue = key.usageIssue(for: algorithm, operation: .sign) {
        if case .unsupportedAlgorithm = issue {
          throw COSEError(code: .unsupportedAlgorithm, message: "Cannot sign: \(issue).")
        }
        throw COSEError(code: .keyNotUsable, message: "Cannot sign: \(issue).")
      }
      guard key.hasPrivateKey else {
        throw COSEError(code: .keyNotUsable, message: "Cannot sign: the key has no private part.")
      }
      do {
        try CryptoKitKeys.checkPrivateKey(key)
      } catch let rejection as CryptoKitKeys.Rejection {
        throw COSEError(code: .invalidKey, message: "Cannot sign: \(rejection.reason).")
      } catch {
        throw COSEError(
          code: .invalidKey,
          message: "Cannot sign: the cryptography provider rejected the private key.")
      }
      self.key = key
      self.algorithm = algorithm
    }

    public func sign(_ toBeSigned: Data) throws -> Data {
      do {
        guard let d = key.d else { throw CryptoKitKeys.Rejection("the key has no private part") }
        switch key.curve {
        case .p256:
          return try P256.Signing.PrivateKey(rawRepresentation: d)
            .signature(for: toBeSigned).rawRepresentation
        case .p384:
          return try P384.Signing.PrivateKey(rawRepresentation: d)
            .signature(for: toBeSigned).rawRepresentation
        case .p521:
          return try P521.Signing.PrivateKey(rawRepresentation: d)
            .signature(for: toBeSigned).rawRepresentation
        case .ed25519:
          return try Curve25519.Signing.PrivateKey(rawRepresentation: d)
            .signature(for: toBeSigned)
        }
      } catch {
        throw COSEError(
          code: .signingFailed,
          message: "The cryptography provider could not produce a \(algorithm.name) signature.")
      }
    }
  }

  /// Conversions from ``COSEKey`` to CryptoKit keys.
  ///
  /// EC2 public keys go in as the X9.63 uncompressed point `04 || x || y`,
  /// not as CryptoKit's `rawRepresentation`: the X9.63 import checks that
  /// the point is on the curve, and the raw import was observed to accept
  /// points that are not. A private scalar out of range is an error too.
  /// Ed25519 public keys are not checked on import; one that is not a valid
  /// point simply never verifies.
  private enum CryptoKitKeys {
    struct Rejection: Error {
      let reason: String
      init(_ reason: String) { self.reason = reason }
    }

    /// The public part as `x || y`, or `nil` for a private-only key.
    private static func coordinates(_ key: COSEKey) -> Data? {
      guard let x = key.x, let y = key.y else { return nil }
      return x + y
    }

    /// The public part as the X9.63 uncompressed point `04 || x || y`, or
    /// `nil` for a private-only key.
    private static func point(_ key: COSEKey) -> Data? {
      coordinates(key).map { Data([0x04]) + $0 }
    }

    private static func privateScalar(_ key: COSEKey) throws -> Data {
      guard let d = key.d else {
        throw Rejection("the key has neither a public nor a private part")
      }
      return d
    }

    static func p256PublicKey(_ key: COSEKey) throws -> P256.Signing.PublicKey {
      if let point = point(key) { return try .init(x963Representation: point) }
      return try P256.Signing.PrivateKey(rawRepresentation: privateScalar(key)).publicKey
    }

    static func p384PublicKey(_ key: COSEKey) throws -> P384.Signing.PublicKey {
      if let point = point(key) { return try .init(x963Representation: point) }
      return try P384.Signing.PrivateKey(rawRepresentation: privateScalar(key)).publicKey
    }

    static func p521PublicKey(_ key: COSEKey) throws -> P521.Signing.PublicKey {
      if let point = point(key) { return try .init(x963Representation: point) }
      return try P521.Signing.PrivateKey(rawRepresentation: privateScalar(key)).publicKey
    }

    static func ed25519PublicKey(_ key: COSEKey) throws -> Curve25519.Signing.PublicKey {
      if let x = key.x { return try .init(rawRepresentation: x) }
      return try Curve25519.Signing.PrivateKey(rawRepresentation: privateScalar(key)).publicKey
    }

    /// Checks that the key has a private part CryptoKit accepts and that
    /// any public part in the map is the one that private part generates.
    static func checkPrivateKey(_ key: COSEKey) throws {
      guard let d = key.d else { throw Rejection("the key has no private part") }
      let derived: Data
      let stated: Data?
      switch key.curve {
      case .p256:
        derived = try P256.Signing.PrivateKey(rawRepresentation: d).publicKey.rawRepresentation
        stated = coordinates(key)
      case .p384:
        derived = try P384.Signing.PrivateKey(rawRepresentation: d).publicKey.rawRepresentation
        stated = coordinates(key)
      case .p521:
        derived = try P521.Signing.PrivateKey(rawRepresentation: d).publicKey.rawRepresentation
        stated = coordinates(key)
      case .ed25519:
        derived = try Curve25519.Signing.PrivateKey(rawRepresentation: d).publicKey
          .rawRepresentation
        stated = key.x
      }
      // Both sides are public keys, so an ordinary comparison is fine.
      if let stated, stated != derived {
        throw Rejection("the key's public part does not belong to its private part")
      }
    }
  }

  extension COSEKey {
    /// A fresh private key for `algorithm`, with the public part included
    /// and `alg` set, from CryptoKit's generator.
    public static func generate(
      for algorithm: COSEAlgorithm,
      keyIdentifier: Data? = nil
    ) throws -> COSEKey {
      let curve: Curve
      let x: Data
      var y: Data?
      let d: Data
      switch COSEAlgorithm(algorithm.label) {
      case .es256:
        let key = P256.Signing.PrivateKey()
        let point = key.publicKey.rawRepresentation
        curve = .p256
        d = key.rawRepresentation
        x = point.prefix(curve.fieldLength)
        y = point.suffix(curve.fieldLength)
      case .es384:
        let key = P384.Signing.PrivateKey()
        let point = key.publicKey.rawRepresentation
        curve = .p384
        d = key.rawRepresentation
        x = point.prefix(curve.fieldLength)
        y = point.suffix(curve.fieldLength)
      case .es512:
        let key = P521.Signing.PrivateKey()
        let point = key.publicKey.rawRepresentation
        curve = .p521
        d = key.rawRepresentation
        x = point.prefix(curve.fieldLength)
        y = point.suffix(curve.fieldLength)
      case .edDSA:
        let key = Curve25519.Signing.PrivateKey()
        curve = .ed25519
        d = key.rawRepresentation
        x = key.publicKey.rawRepresentation
      case .other:
        throw COSEError(
          code: .unsupportedAlgorithm,
          message: "Cannot generate a key for unsupported algorithm \(algorithm.name).")
      }
      return try COSEKey(
        curve: curve,
        x: Data(x),
        y: y.map { Data($0) },
        d: d,
        keyIdentifier: keyIdentifier,
        algorithm: algorithm)
    }
  }
#endif

// MARK: - Key-based entry points

extension COSESign1 {
  /// Whether this build has a cryptography provider. `false` where CryptoKit
  /// is unavailable: there ``verify(key:externalAAD:detachedPayload:options:)``
  /// reports ``COSEVerificationIssue/cryptographyUnavailable`` and a custom
  /// ``COSEVerifier`` is needed.
  public static var isCryptographyAvailable: Bool {
    #if canImport(CryptoKit)
      true
    #else
      false
    #endif
  }

  /// Checks the signature against `key` with the platform's cryptography.
  ///
  /// The message's `kid` is not compared with the key's: a key identifier is
  /// a lookup hint, and choosing the key is the caller's decision. See
  /// ``verify(with:externalAAD:detachedPayload:options:)`` for the checks
  /// made and ``COSEKey/usageIssue(for:operation:)`` for the key policy.
  public func verify(
    key: COSEKey,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    options: COSEVerificationOptions = COSEVerificationOptions()
  ) -> COSEVerificationResult {
    #if canImport(CryptoKit)
      verify(
        with: CryptoKitCOSEVerifier(key: key),
        externalAAD: externalAAD,
        detachedPayload: detachedPayload,
        options: options)
    #else
      .notChecked(.cryptographyUnavailable)
    #endif
  }

  /// Signs `payload` with the private part of `key` and the platform's
  /// cryptography. `algorithm` defaults to the key's `alg`, or else to the
  /// algorithm this package pairs with the key's curve. The key's `kid` is
  /// not copied into the headers; pass it in `unprotected` if wanted.
  public static func sign(
    payload: Data,
    detached: Bool = false,
    protected: COSEHeaderMap = COSEHeaderMap(),
    unprotected: COSEHeaderMap = COSEHeaderMap(),
    externalAAD: Data = Data(),
    tagged: Bool = true,
    key: COSEKey,
    algorithm: COSEAlgorithm? = nil
  ) throws -> COSESign1 {
    #if canImport(CryptoKit)
      try sign(
        payload: payload,
        detached: detached,
        protected: protected,
        unprotected: unprotected,
        externalAAD: externalAAD,
        tagged: tagged,
        signer: try CryptoKitCOSESigner(key: key, algorithm: algorithm))
    #else
      throw COSEError(
        code: .cryptographyUnavailable,
        message: "No cryptography provider is available on this platform.")
    #endif
  }
}
