import CBORLD
import Foundation

/// One header bucket: a map from labels to values (RFC 9052 section 3).
///
/// A value of this type always satisfies the per-bucket rules: labels are
/// unique, and the common header parameters `alg` (1), `crit` (2),
/// `content type` (3), `kid` (4), `IV` (5), and `Partial IV` (6) have the
/// types of RFC 9052 Table 3. Countersignature parameters (7, 9, 11, 12) are
/// rejected as an unsupported structure.
public struct COSEHeaderMap: Sendable, Hashable {
  /// One label and its value.
  public struct Entry: Sendable, Hashable {
    public let label: COSELabel
    public let value: CBORItem

    public init(label: COSELabel, value: CBORItem) {
      self.label = label
      self.value = value
    }
  }

  static let algorithmLabel: COSELabel = 1
  static let criticalLabel: COSELabel = 2
  static let contentTypeLabel: COSELabel = 3
  static let keyIdentifierLabel: COSELabel = 4

  private var storage: COSELabelEntries

  /// An empty bucket.
  public init() {
    storage = COSELabelEntries()
  }

  /// Checks and wraps a decoded header map.
  public init(_ item: CBORItem) throws {
    let storage = try COSELabelEntries(map: item, what: "COSE header", code: .malformedHeader)
    try Self.validate(storage)
    self.storage = storage
  }

  /// Builds a bucket from its common parameters and any further entries.
  /// `additional` may not repeat a label or restate a common parameter that
  /// is also given as an argument.
  public init(
    algorithm: COSEAlgorithm? = nil,
    critical: [COSELabel]? = nil,
    contentType: COSEContentType? = nil,
    keyIdentifier: Data? = nil,
    additional: KeyValuePairs<COSELabel, CBORItem> = [:]
  ) throws {
    var pairs: [CBORItemPair] = []
    if let algorithm {
      pairs.append(.init(key: Self.algorithmLabel.item, value: algorithm.label.item))
    }
    if let critical {
      pairs.append(.init(key: Self.criticalLabel.item, value: .array(critical.map(\.item))))
    }
    if let contentType {
      pairs.append(.init(key: Self.contentTypeLabel.item, value: contentType.item))
    }
    if let keyIdentifier {
      pairs.append(.init(key: Self.keyIdentifierLabel.item, value: .bytes(keyIdentifier)))
    }
    for (label, value) in additional {
      pairs.append(.init(key: label.item, value: value))
    }
    try self.init(.map(pairs))
  }

  /// The entries in encoded order.
  public var entries: [Entry] {
    storage.entries.map { Entry(label: $0.label, value: $0.value) }
  }

  public var labels: [COSELabel] { storage.labels }

  public var isEmpty: Bool { storage.isEmpty }

  /// The raw value for any label.
  public subscript(label: COSELabel) -> CBORItem? { storage[label] }

  /// The bucket as a CBOR map.
  public var item: CBORItem { storage.item }

  /// `alg` (label 1).
  public var algorithm: COSEAlgorithm? {
    storage[Self.algorithmLabel].flatMap(COSELabel.init).map(COSEAlgorithm.init)
  }

  /// `crit` (label 2): the labels a recipient must understand.
  public var critical: [COSELabel]? {
    storage[Self.criticalLabel]?.arrayValue?.compactMap(COSELabel.init)
  }

  /// `content type` (label 3).
  public var contentType: COSEContentType? {
    switch storage[Self.contentTypeLabel] {
    case .unsigned(let value): .coapContentFormat(value)
    case .text(let value): .mediaType(value)
    default: nil
    }
  }

  /// `kid` (label 4).
  public var keyIdentifier: Data? { storage[Self.keyIdentifierLabel]?.bytesValue }

  /// A copy with `algorithm` as its `alg`.
  func settingAlgorithm(_ algorithm: COSEAlgorithm) -> COSEHeaderMap {
    var copy = self
    copy.storage.set(Self.algorithmLabel, to: algorithm.label.item)
    return copy
  }

  private static func validate(_ storage: COSELabelEntries) throws {
    var hasIV = false
    var hasPartialIV = false
    for entry in storage.entries {
      guard case .int(let label) = entry.label else { continue }
      switch label {
      case 1:
        guard COSELabel(entry.value) != nil else {
          throw COSEError.malformedHeader("alg (label 1) must be an integer or a text string.")
        }
      case 2:
        guard case .array(let labels) = entry.value, !labels.isEmpty,
          labels.allSatisfy({ COSELabel($0) != nil })
        else {
          throw COSEError.malformedHeader("crit (label 2) must be a non-empty array of labels.")
        }
      case 3:
        switch entry.value {
        case .unsigned:
          break
        case .text(let value):
          guard let first = value.unicodeScalars.first, let last = value.unicodeScalars.last,
            !first.properties.isWhitespace, !last.properties.isWhitespace
          else {
            throw COSEError.malformedHeader(
              "content type (label 3) must not be empty or have leading or trailing whitespace.")
          }
        default:
          throw COSEError.malformedHeader(
            "content type (label 3) must be an unsigned integer or a text string.")
        }
      case 4:
        guard case .bytes = entry.value else {
          throw COSEError.malformedHeader("kid (label 4) must be a byte string.")
        }
      case 5:
        guard case .bytes = entry.value else {
          throw COSEError.malformedHeader("IV (label 5) must be a byte string.")
        }
        hasIV = true
      case 6:
        guard case .bytes = entry.value else {
          throw COSEError.malformedHeader("Partial IV (label 6) must be a byte string.")
        }
        hasPartialIV = true
      case 7, 9, 11, 12:
        // RFC 8152 counter signature (7) and CounterSignature0 (9); RFC 9338
        // Countersignature version 2 (11) and Countersignature0 version 2 (12).
        throw COSEError.unsupportedStructure("countersignature header parameter (label \(label))")
      default:
        break
      }
    }
    if hasIV && hasPartialIV {
      throw COSEError.malformedHeader(
        "IV (label 5) and Partial IV (label 6) must not both be present.")
    }
  }
}

/// The two header buckets of a COSE message.
///
/// The protected bucket is kept as the exact bytes the message carried next
/// to its parsed form, because those bytes, not a re-encoding of the map, are
/// what a signature covers. A value of this type always satisfies the
/// cross-bucket rules: no label is in both buckets, `crit` is only in the
/// protected bucket, and every label `crit` lists is in the protected bucket.
public struct COSEHeaders: Sendable, Hashable {
  /// The content of the protected `bstr` exactly as received or produced.
  /// Zero length when the protected bucket was sent as an empty byte string.
  public let protectedBytes: Data
  /// The map ``protectedBytes`` decodes to; empty for zero-length bytes.
  public let protected: COSEHeaderMap
  public let unprotected: COSEHeaderMap

  /// No header parameters at all.
  public init() {
    protectedBytes = Data()
    protected = COSEHeaderMap()
    unprotected = COSEHeaderMap()
  }

  /// Wraps received buckets. `protectedBytes` must be empty or the encoding
  /// of exactly one CBOR map.
  public init(
    protectedBytes: Data,
    unprotected: COSEHeaderMap,
    limits: CBORLDDecodingLimits = .strict
  ) throws {
    let protected: COSEHeaderMap
    if protectedBytes.isEmpty {
      protected = COSEHeaderMap()
    } else {
      let item = try CBORItem.decode(protectedBytes, limits: limits)
      guard case .map = item else {
        throw COSEError.malformedHeader(
          "The protected header must be a zero-length byte string or an encoded CBOR map.")
      }
      protected = try COSEHeaderMap(item)
    }
    try Self.checkBuckets(protected: protected, unprotected: unprotected)
    self.protectedBytes = protectedBytes
    self.protected = protected
    self.unprotected = unprotected
  }

  /// Serialises `protected` for a new message. An empty map becomes a
  /// zero-length byte string, as RFC 9052 section 3 recommends; any other map
  /// is written in RFC 8949 core deterministic encoding.
  public init(protected: COSEHeaderMap, unprotected: COSEHeaderMap = COSEHeaderMap()) throws {
    try Self.checkBuckets(protected: protected, unprotected: unprotected)
    protectedBytes = protected.isEmpty ? Data() : try protected.item.encoded(.deterministic)
    self.protected = protected
    self.unprotected = unprotected
  }

  private static func checkBuckets(
    protected: COSEHeaderMap,
    unprotected: COSEHeaderMap
  ) throws {
    let protectedLabels = Set(protected.labels)
    if let shared = unprotected.labels.first(where: protectedLabels.contains) {
      throw COSEError(
        code: .duplicateHeaderLabel,
        message: "Header label \(shared) is in both the protected and the unprotected bucket.")
    }
    if unprotected[COSEHeaderMap.criticalLabel] != nil {
      throw COSEError(
        code: .invalidCriticalHeader,
        message: "crit (label 2) must be in the protected bucket.")
    }
    if let missing = protected.critical?.first(where: { !protectedLabels.contains($0) }) {
      throw COSEError(
        code: .invalidCriticalHeader,
        message: "crit lists label \(missing), which is not in the protected bucket.")
    }
  }

  /// The bytes that stand for the protected bucket in a `Sig_structure`:
  /// ``protectedBytes``, except that a bucket with no parameters is always
  /// the zero-length byte string, also when it was received as an encoded
  /// empty map (RFC 9052 section 4.4).
  public var protectedBytesForSignature: Data {
    protected.isEmpty ? Data() : protectedBytes
  }

  /// The value for `label`, from the protected bucket if it is there and
  /// otherwise from the unprotected one.
  public subscript(label: COSELabel) -> CBORItem? {
    protected[label] ?? unprotected[label]
  }

  /// `alg` from either bucket. Check ``isAlgorithmProtected`` before relying
  /// on it.
  public var algorithm: COSEAlgorithm? { protected.algorithm ?? unprotected.algorithm }

  /// Whether `alg` is in the protected bucket and so covered by the signature.
  public var isAlgorithmProtected: Bool { protected.algorithm != nil }

  /// `crit`, which is only ever in the protected bucket.
  public var critical: [COSELabel]? { protected.critical }

  /// `content type` from either bucket.
  public var contentType: COSEContentType? { protected.contentType ?? unprotected.contentType }

  /// `kid` from either bucket. A key identifier is a lookup hint, not an
  /// authenticated statement about the signer.
  public var keyIdentifier: Data? { protected.keyIdentifier ?? unprotected.keyIdentifier }
}
