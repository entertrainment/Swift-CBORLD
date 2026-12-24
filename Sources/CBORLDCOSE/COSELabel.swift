import CBORLD
import Foundation

/// A COSE label: the integer or text string that keys a header parameter, a
/// key parameter, or a CWT claim (RFC 9052 section 1.5).
///
/// Text labels compare by their UTF-8 bytes, as CBOR does, not by Swift's
/// canonical equivalence. Integer labels outside the `Int64` range are not
/// representable and are rejected when a map is decoded.
public enum COSELabel: Sendable, CustomStringConvertible {
  case int(Int64)
  case text(String)

  /// The label an integer or text item denotes, or `nil` for any other item
  /// and for integers outside the `Int64` range.
  public init?(_ item: CBORItem) {
    switch item {
    case .unsigned, .negative:
      guard let value = item.integerValue else { return nil }
      self = .int(value)
    case .text(let value):
      self = .text(value)
    default:
      return nil
    }
  }

  /// The label as a CBOR item.
  public var item: CBORItem {
    switch self {
    case .int(let value): CBORItem(value)
    case .text(let value): .text(value)
    }
  }

  public var description: String {
    switch self {
    case .int(let value): String(value)
    case .text(let value): "\"\(value)\""
    }
  }
}

extension COSELabel: Hashable {
  public static func == (lhs: COSELabel, rhs: COSELabel) -> Bool {
    switch (lhs, rhs) {
    case (.int(let left), .int(let right)): left == right
    case (.text(let left), .text(let right)): left.utf8.elementsEqual(right.utf8)
    default: false
    }
  }

  public func hash(into hasher: inout Hasher) {
    switch self {
    case .int(let value):
      hasher.combine(0 as UInt8)
      hasher.combine(value)
    case .text(let value):
      hasher.combine(1 as UInt8)
      for byte in value.utf8 { hasher.combine(byte) }
    }
  }
}

extension COSELabel: ExpressibleByIntegerLiteral, ExpressibleByStringLiteral {
  public init(integerLiteral value: Int64) { self = .int(value) }
  public init(stringLiteral value: String) { self = .text(value) }
}

/// A COSE algorithm identifier (the `alg` header and key parameter).
///
/// Only the four signature algorithms this module implements are named;
/// every other registered or private value is carried as ``other(_:)`` and
/// reported as unsupported when a signature is checked. Two values are equal
/// when their labels are.
public enum COSEAlgorithm: Sendable, CustomStringConvertible {
  /// ECDSA with SHA-256 (-7).
  case es256
  /// ECDSA with SHA-384 (-35).
  case es384
  /// ECDSA with SHA-512 (-36).
  case es512
  /// EdDSA (-8). This module implements it with Ed25519 only.
  case edDSA
  case other(COSELabel)

  public init(_ label: COSELabel) {
    switch label {
    case .int(-7): self = .es256
    case .int(-35): self = .es384
    case .int(-36): self = .es512
    case .int(-8): self = .edDSA
    default: self = .other(label)
    }
  }

  /// The value from the COSE Algorithms registry.
  public var label: COSELabel {
    switch self {
    case .es256: .int(-7)
    case .es384: .int(-35)
    case .es512: .int(-36)
    case .edDSA: .int(-8)
    case .other(let label): label
    }
  }

  /// The registered name for an implemented algorithm, otherwise the label.
  public var name: String {
    switch COSEAlgorithm(label) {
    case .es256: "ES256"
    case .es384: "ES384"
    case .es512: "ES512"
    case .edDSA: "EdDSA"
    case .other(let label): label.description
    }
  }

  /// Whether this module has an implementation for the algorithm on
  /// platforms that provide CryptoKit.
  public var isImplemented: Bool {
    if case .other = COSEAlgorithm(label) { false } else { true }
  }

  public var description: String { name }
}

extension COSEAlgorithm: Hashable {
  public static func == (lhs: COSEAlgorithm, rhs: COSEAlgorithm) -> Bool {
    lhs.label == rhs.label
  }

  public func hash(into hasher: inout Hasher) {
    hasher.combine(label)
  }
}

/// The `content type` header parameter (label 3): a CoAP Content-Format
/// number or a media type.
public enum COSEContentType: Sendable, Hashable, CustomStringConvertible {
  case coapContentFormat(UInt64)
  case mediaType(String)

  public var description: String {
    switch self {
    case .coapContentFormat(let value): String(value)
    case .mediaType(let value): value
    }
  }

  var item: CBORItem {
    switch self {
    case .coapContentFormat(let value): .unsigned(value)
    case .mediaType(let value): .text(value)
    }
  }
}

/// The entries of a CBOR map whose keys are COSE labels, in encoded order
/// and without duplicates.
struct COSELabelEntries: Sendable, Hashable {
  struct Entry: Sendable, Hashable {
    var label: COSELabel
    var value: CBORItem
  }

  private(set) var entries: [Entry] = []

  init() {}

  /// Fails with `code` when `item` is not a map, a key is not a label, or a
  /// label repeats.
  init(map item: CBORItem, what: String, code: COSEError.Code) throws {
    guard case .map(let pairs) = item else {
      throw COSEError(code: code, message: "\(what) must be a CBOR map.")
    }
    var seen: Set<COSELabel> = []
    seen.reserveCapacity(pairs.count)
    entries.reserveCapacity(pairs.count)
    for pair in pairs {
      guard let label = COSELabel(pair.key) else {
        throw COSEError(
          code: code,
          message: "\(what) has a key that is not an integer in the Int64 range or a text string.")
      }
      guard seen.insert(label).inserted else {
        throw COSEError(code: code, message: "\(what) repeats the label \(label).")
      }
      entries.append(Entry(label: label, value: pair.value))
    }
  }

  var labels: [COSELabel] { entries.map(\.label) }

  var isEmpty: Bool { entries.isEmpty }

  subscript(label: COSELabel) -> CBORItem? {
    entries.first { $0.label == label }?.value
  }

  /// Replaces the value for `label`, or appends a new entry.
  mutating func set(_ label: COSELabel, to value: CBORItem) {
    if let index = entries.firstIndex(where: { $0.label == label }) {
      entries[index].value = value
    } else {
      entries.append(Entry(label: label, value: value))
    }
  }

  mutating func remove(_ label: COSELabel) {
    entries.removeAll { $0.label == label }
  }

  var item: CBORItem {
    .map(entries.map { CBORItemPair(key: $0.label.item, value: $0.value) })
  }
}
