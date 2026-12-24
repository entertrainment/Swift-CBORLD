import CBORLD
import Foundation

/// A value of the `key_ops` key parameter (RFC 9052 Table 5).
public struct COSEKeyOperation: Sendable, Hashable, CustomStringConvertible {
  public let label: COSELabel

  public init(_ label: COSELabel) {
    self.label = label
  }

  /// The key is used to create signatures (1).
  public static let sign = COSEKeyOperation(1)
  /// The key is used to verify signatures (2).
  public static let verify = COSEKeyOperation(2)

  public var description: String {
    switch label {
    case .int(1): "sign"
    case .int(2): "verify"
    case .int(3): "encrypt"
    case .int(4): "decrypt"
    case .int(5): "wrap key"
    case .int(6): "unwrap key"
    case .int(7): "derive key"
    case .int(8): "derive bits"
    case .int(9): "MAC create"
    case .int(10): "MAC verify"
    default: label.description
    }
  }
}

/// A signature key decoded from a COSE_Key map (RFC 9052 section 7,
/// RFC 9053 section 7).
///
/// Two key types are implemented: `EC2` on P-256, P-384, and P-521 with both
/// coordinates as byte strings, and `OKP` on Ed25519. Coordinates and private
/// keys must have exactly the curve's length; leading zeros are significant.
/// Other well-formed keys (symmetric keys, X25519, X448, Ed448, other
/// curves, and `EC2` keys whose `y` is a point-compression sign bit) fail
/// with ``COSEError/Code/unsupportedKey``.
///
/// A key may hold private material. Its description and mirror leave that
/// out; ``item`` and ``encoded()`` do not.
public struct COSEKey: Sendable, Hashable {
  /// The `kty` values implemented here.
  public enum KeyType: Int64, Sendable, Hashable, CustomStringConvertible {
    /// Octet Key Pair (1).
    case okp = 1
    /// Elliptic curve key with x- and y-coordinates (2).
    case ec2 = 2

    public var description: String {
      switch self {
      case .okp: "OKP"
      case .ec2: "EC2"
      }
    }
  }

  /// The `crv` values implemented here (RFC 9053 Table 18).
  public enum Curve: Int64, Sendable, Hashable, CaseIterable, CustomStringConvertible {
    case p256 = 1
    case p384 = 2
    case p521 = 3
    case ed25519 = 6

    /// The key type the curve belongs to.
    public var keyType: KeyType {
      switch self {
      case .p256, .p384, .p521: .ec2
      case .ed25519: .okp
      }
    }

    /// The byte length of a coordinate (`x`, `y`) and of the private key.
    public var fieldLength: Int {
      switch self {
      case .p256: 32
      case .p384: 48
      case .p521: 66
      case .ed25519: 32
      }
    }

    /// The signature algorithm this package pairs with the curve.
    public var signatureAlgorithm: COSEAlgorithm {
      switch self {
      case .p256: .es256
      case .p384: .es384
      case .p521: .es512
      case .ed25519: .edDSA
      }
    }

    public var description: String {
      switch self {
      case .p256: "P-256"
      case .p384: "P-384"
      case .p521: "P-521"
      case .ed25519: "Ed25519"
      }
    }
  }

  public let keyType: KeyType
  public let curve: Curve
  /// `kid` (label 2).
  public let keyIdentifier: Data?
  /// `alg` (label 3): when present, the only algorithm the key may be used
  /// with.
  public let algorithm: COSEAlgorithm?
  /// `key_ops` (label 4): when present, the only operations the key may be
  /// used for.
  public let keyOperations: [COSEKeyOperation]?
  /// The public key: the x-coordinate for `EC2`, the whole public key for
  /// `OKP`. `nil` for a private key sent without its public part.
  public let x: Data?
  /// The y-coordinate of an `EC2` key.
  public let y: Data?
  /// The private key, when the map carries one.
  public let d: Data?

  private let storage: COSELabelEntries

  /// Decodes one COSE_Key.
  public init(decoding data: Data, limits: CBORLDDecodingLimits = .strict) throws {
    try self.init(try CBORItem.decode(data, limits: limits))
  }

  /// Checks and wraps an already decoded COSE_Key map.
  public init(_ item: CBORItem) throws {
    let storage = try COSELabelEntries(map: item, what: "COSE_Key", code: .invalidKey)

    guard let keyTypeItem = storage[1] else {
      throw COSEError.invalidKey("A COSE_Key must have a kty (label 1).")
    }
    guard let keyTypeLabel = COSELabel(keyTypeItem) else {
      throw COSEError.invalidKey("kty (label 1) must be an integer or a text string.")
    }
    guard case .int(let keyTypeValue) = keyTypeLabel, let keyType = KeyType(rawValue: keyTypeValue)
    else {
      throw COSEError.unsupportedKey(
        "Key type \(keyTypeLabel) is not supported; only OKP (1) and EC2 (2) are.")
    }

    var keyIdentifier: Data?
    if let value = storage[2] {
      guard case .bytes(let bytes) = value else {
        throw COSEError.invalidKey("kid (label 2) must be a byte string.")
      }
      keyIdentifier = bytes
    }

    var algorithm: COSEAlgorithm?
    if let value = storage[3] {
      guard let label = COSELabel(value) else {
        throw COSEError.invalidKey("alg (label 3) must be an integer or a text string.")
      }
      algorithm = COSEAlgorithm(label)
    }

    var keyOperations: [COSEKeyOperation]?
    if let value = storage[4] {
      guard case .array(let items) = value, !items.isEmpty else {
        throw COSEError.invalidKey("key_ops (label 4) must be a non-empty array.")
      }
      var operations: [COSEKeyOperation] = []
      for item in items {
        guard let label = COSELabel(item) else {
          throw COSEError.invalidKey("key_ops (label 4) must hold integers or text strings.")
        }
        operations.append(COSEKeyOperation(label))
      }
      keyOperations = operations
    }

    if let value = storage[5] {
      guard case .bytes = value else {
        throw COSEError.invalidKey("Base IV (label 5) must be a byte string.")
      }
    }

    guard let curveItem = storage[-1] else {
      throw COSEError.invalidKey("An \(keyType) key must have a crv (label -1).")
    }
    guard let curveLabel = COSELabel(curveItem) else {
      throw COSEError.invalidKey("crv (label -1) must be an integer or a text string.")
    }
    guard case .int(let curveValue) = curveLabel, let curve = Curve(rawValue: curveValue) else {
      // X25519 (4), X448 (5), and Ed448 (7) are registered OKP curves that
      // this module does not implement.
      throw COSEError.unsupportedKey("Curve \(curveLabel) is not supported.")
    }
    guard curve.keyType == keyType else {
      throw COSEError.invalidKey("Curve \(curve) is not a curve of key type \(keyType).")
    }

    func field(_ label: COSELabel, _ name: String) throws -> Data? {
      guard let value = storage[label] else { return nil }
      guard case .bytes(let bytes) = value else {
        throw COSEError.invalidKey("\(name) (label \(label)) must be a byte string.")
      }
      guard bytes.count == curve.fieldLength else {
        throw COSEError.invalidKey(
          "\(name) (label \(label)) must be \(curve.fieldLength) bytes for \(curve); found \(bytes.count)."
        )
      }
      return bytes
    }

    let x = try field(-2, "x")
    let d = try field(-4, "d")
    var y: Data?
    if keyType == .ec2 {
      if case .bool = storage[-3] {
        throw COSEError.unsupportedKey(
          "Point-compressed EC2 keys (y as a sign bit) are not supported.")
      }
      y = try field(-3, "y")
      guard (x == nil) == (y == nil) else {
        throw COSEError.invalidKey("An EC2 key must have both x and y or neither.")
      }
    }
    guard x != nil || d != nil else {
      throw COSEError.invalidKey("The key has neither a public key (x) nor a private key (d).")
    }

    self.keyType = keyType
    self.curve = curve
    self.keyIdentifier = keyIdentifier
    self.algorithm = algorithm
    self.keyOperations = keyOperations
    self.x = x
    self.y = y
    self.d = d
    self.storage = storage
  }

  /// Builds a key from its parameters, applying the same checks as decoding.
  /// Pass `y` for `EC2` curves only.
  public init(
    curve: Curve,
    x: Data?,
    y: Data? = nil,
    d: Data? = nil,
    keyIdentifier: Data? = nil,
    algorithm: COSEAlgorithm? = nil,
    keyOperations: [COSEKeyOperation]? = nil
  ) throws {
    guard curve.keyType == .ec2 || y == nil else {
      throw COSEError.invalidKey("An OKP key has no y.")
    }
    var pairs: [CBORItemPair] = [.init(key: 1, value: CBORItem(curve.keyType.rawValue))]
    if let keyIdentifier { pairs.append(.init(key: 2, value: .bytes(keyIdentifier))) }
    if let algorithm { pairs.append(.init(key: 3, value: algorithm.label.item)) }
    if let keyOperations {
      pairs.append(.init(key: 4, value: .array(keyOperations.map(\.label.item))))
    }
    pairs.append(.init(key: -1, value: CBORItem(curve.rawValue)))
    if let x { pairs.append(.init(key: -2, value: .bytes(x))) }
    if let y { pairs.append(.init(key: -3, value: .bytes(y))) }
    if let d { pairs.append(.init(key: -4, value: .bytes(d))) }
    try self.init(.map(pairs))
  }

  /// Whether the key carries private material.
  public var hasPrivateKey: Bool { d != nil }

  /// The same key without its private part, or `nil` when the map has no
  /// public part to keep.
  public var publicKey: COSEKey? {
    guard x != nil else { return nil }
    guard d != nil else { return self }
    var entries = storage
    entries.remove(-4)
    return try? COSEKey(entries.item)
  }

  /// The labels of every parameter in the map, in encoded order.
  public var labels: [COSELabel] { storage.labels }

  /// The raw value of any parameter. Label -4 is the private key.
  public subscript(label: COSELabel) -> CBORItem? { storage[label] }

  /// The whole COSE_Key map, private key included.
  public var item: CBORItem { storage.item }

  /// The COSE_Key in RFC 8949 core deterministic encoding, private key
  /// included.
  public func encoded() throws -> Data {
    try item.encoded(.deterministic)
  }

  /// Why this key may not be used with `algorithm` for `operation`, or `nil`
  /// when it may.
  ///
  /// This is the package's key policy:
  ///
  /// - The algorithm must be one this module implements.
  /// - The curve must be the algorithm's: ES256 with P-256, ES384 with
  ///   P-384, ES512 with P-521, and EdDSA with Ed25519. RFC 9053 section 2.1
  ///   only suggests the ECDSA pairings (RFC 8152 required them); this
  ///   package enforces them, so a message signed with, say, ES512 over a
  ///   P-256 key is reported as a mismatch rather than verified.
  /// - A key with an `alg` may be used with that algorithm only
  ///   (RFC 9052 section 7.1).
  /// - A key with `key_ops` must list the operation (RFC 9053 sections 2.1
  ///   and 2.2). Text-string operations are never treated as `sign` or
  ///   `verify`.
  public func usageIssue(
    for algorithm: COSEAlgorithm,
    operation: COSEKeyOperation
  ) -> COSEVerificationIssue? {
    guard algorithm.isImplemented else { return .unsupportedAlgorithm(algorithm) }
    guard curve.signatureAlgorithm == algorithm else {
      return .keyAlgorithmMismatch(
        "\(algorithm.name) cannot be used with a \(keyType) key on \(curve)")
    }
    if let restricted = self.algorithm, restricted != algorithm {
      return .keyAlgorithmMismatch(
        "the key is restricted to \(restricted.name), not \(algorithm.name)")
    }
    if let keyOperations, !keyOperations.contains(operation) {
      return .keyOperationNotPermitted(operation)
    }
    return nil
  }
}

extension COSEKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
  public var description: String {
    var parts = ["\(keyType) \(curve)"]
    if let keyIdentifier {
      parts.append("kid \(keyIdentifier.map { String(format: "%02x", $0) }.joined())")
    }
    if let algorithm { parts.append("alg \(algorithm.name)") }
    parts.append(hasPrivateKey ? "private" : "public")
    return "COSEKey(\(parts.joined(separator: ", ")))"
  }

  public var debugDescription: String { description }

  /// A mirror without the private key, so that `dump` and string
  /// interpolation do not print it.
  public var customMirror: Mirror {
    Mirror(
      self,
      children: [
        "keyType": keyType,
        "curve": curve,
        "keyIdentifier": keyIdentifier as Any,
        "algorithm": algorithm as Any,
        "hasPrivateKey": hasPrivateKey,
      ],
      displayStyle: .struct)
  }
}

/// The keys of a COSE_KeySet (RFC 9052 section 7).
///
/// Each element is processed on its own: an element that is malformed or of
/// an unsupported kind is left out of ``keys`` and recorded in ``skipped``,
/// and does not fail the set.
public struct COSEKeySet: Sendable, Hashable {
  /// An element that could not be used, and why.
  public struct Skipped: Sendable, Hashable {
    /// The element's position in the set.
    public let index: Int
    public let error: COSEError
  }

  /// The usable keys, in the order of the set.
  public let keys: [COSEKey]
  public let skipped: [Skipped]

  public init(keys: [COSEKey]) {
    self.keys = keys
    self.skipped = []
  }

  /// Decodes a COSE_KeySet. Fails only when the input is not a non-empty
  /// CBOR array.
  public init(decoding data: Data, limits: CBORLDDecodingLimits = .strict) throws {
    try self.init(try CBORItem.decode(data, limits: limits))
  }

  /// Checks and wraps an already decoded COSE_KeySet array.
  public init(_ item: CBORItem) throws {
    guard case .array(let elements) = item, !elements.isEmpty else {
      throw COSEError(
        code: .invalidKeySet,
        message: "A COSE_KeySet must be a non-empty CBOR array.")
    }
    var keys: [COSEKey] = []
    var skipped: [Skipped] = []
    for (index, element) in elements.enumerated() {
      do {
        keys.append(try COSEKey(element))
      } catch let error as COSEError {
        skipped.append(Skipped(index: index, error: error))
      }
    }
    self.keys = keys
    self.skipped = skipped
  }

  /// The keys whose `kid` is `keyIdentifier`. Key identifiers are not
  /// unique, so there may be several; try each.
  public func keys(withIdentifier keyIdentifier: Data) -> [COSEKey] {
    keys.filter { $0.keyIdentifier == keyIdentifier }
  }

  /// The set as a CBOR array of its usable keys.
  public var item: CBORItem { .array(keys.map(\.item)) }
}
