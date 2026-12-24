import CBORLD
import Foundation

/// The notation of the items that are not containers.
enum Scalars {
  private static let hexDigits = Array("0123456789abcdef".utf8)

  /// Lowercase base16 without separators.
  static func hex<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
    var output: [UInt8] = []
    output.reserveCapacity(bytes.underestimatedCount * 2)
    for byte in bytes {
      output.append(hexDigits[Int(byte >> 4)])
      output.append(hexDigits[Int(byte & 0x0f)])
    }
    return String(decoding: output, as: UTF8.self)
  }

  /// A byte string as `h'..'`.
  static func hexString<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
    "h'" + hex(bytes) + "'"
  }

  /// The integer `-1 - argument` of major type 1.
  static func negative(_ argument: UInt64) -> String {
    argument == UInt64.max ? "-18446744073709551616" : "-" + String(argument + 1)
  }

  /// A simple value. 20...23 are written by name because that is what they
  /// encode as.
  static func simple(_ value: UInt8) -> String {
    switch value {
    case 20: "false"
    case 21: "true"
    case 22: "null"
    case 23: "undefined"
    default: "simple(\(value))"
    }
  }

  /// The encoding indicator for additional information 24...27.
  static func widthIndicator(info: UInt8) -> String {
    info >= 24 && info <= 27 ? "_\(info - 24)" : ""
  }

  // MARK: Text

  /// A text string in double quotes with JSON escapes.
  ///
  /// Whatever `escapesNonASCII` says, characters that could disturb a
  /// terminal or misrepresent the string are escaped: C0 and C1 controls,
  /// the line and paragraph separators, the bidirectional formatting
  /// characters, and the byte order mark.
  static func quoted(_ string: String, escapesNonASCII: Bool) -> String {
    var output = "\""
    for scalar in string.unicodeScalars {
      switch scalar.value {
      case 0x22: output += "\\\""
      case 0x5c: output += "\\\\"
      case 0x08: output += "\\b"
      case 0x09: output += "\\t"
      case 0x0a: output += "\\n"
      case 0x0c: output += "\\f"
      case 0x0d: output += "\\r"
      case 0..<0x20, 0x7f...0x9f, 0x2028, 0x2029, 0x202a...0x202e, 0x2066...0x2069, 0xfeff:
        output += unicodeEscape(UInt16(scalar.value))
      case 0x80...:
        if escapesNonASCII {
          UTF16.encode(scalar) { output += unicodeEscape($0) }
        } else {
          output.unicodeScalars.append(scalar)
        }
      default:
        output.unicodeScalars.append(scalar)
      }
    }
    output += "\""
    return output
  }

  private static func unicodeEscape(_ unit: UInt16) -> String {
    "\\u" + hex([UInt8(unit >> 8), UInt8(unit & 0xff)])
  }

  // MARK: Floats

  /// A float, with its width indicator when `options` ask for one.
  static func float(_ float: CBORFloat, options: CBORDiagnostic.Options) -> String {
    var output = floatText(float.value)
    if options.floatWidthIndicators
      || (options.encodingIndicators && float.width != float.preferred.width)
    {
      switch float.width {
      case .half: output += "_1"
      case .single: output += "_2"
      case .double: output += "_3"
      }
    }
    return output
  }

  /// The shortest decimal that reads back as `value`, laid out as RFC 8949
  /// Appendix A does: plain digits for magnitudes from 1e-7 up to 1e21 and
  /// an exponent beyond, always with a fraction (`1.0`, `1.0e+300`).
  static func floatText(_ value: Double) -> String {
    if value.isNaN { return "NaN" }
    if value.isInfinite { return value < 0 ? "-Infinity" : "Infinity" }
    let sign = value.sign == .minus ? "-" : ""
    if value == 0 { return sign + "0.0" }

    // Swift's description already has the shortest round-trip digits; only
    // the layout differs. Read it as digits and a decimal exponent.
    let description = Array(value.magnitude.description.utf8)
    var digits: [UInt8] = []
    var integerDigits = 0
    var exponent = 0
    var seenPoint = false
    var position = 0
    while position < description.count {
      let byte = description[position]
      position += 1
      if byte >= 0x30 && byte <= 0x39 {
        digits.append(byte)
        if !seenPoint { integerDigits += 1 }
      } else if byte == 0x2e {
        seenPoint = true
      } else {
        // "e" and then a signed exponent.
        exponent = Int(String(decoding: description[position...], as: UTF8.self)) ?? 0
        break
      }
    }
    // The value is 0.d1d2d3... × 10^point.
    var point = integerDigits + exponent
    var leadingZeros = 0
    while leadingZeros < digits.count - 1 && digits[leadingZeros] == 0x30 { leadingZeros += 1 }
    digits.removeFirst(leadingZeros)
    point -= leadingZeros
    while digits.count > 1 && digits.last == 0x30 { digits.removeLast() }
    guard !digits.isEmpty else { return sign + String(decoding: description, as: UTF8.self) }

    let zero = UInt8(0x30)
    var output: [UInt8] = []
    if point >= digits.count && point <= 21 {
      output = digits + [UInt8](repeating: zero, count: point - digits.count) + [0x2e, zero]
    } else if point > 0 && point <= 21 {
      output = digits[..<point] + [0x2e] + digits[point...]
    } else if point > -6 && point <= 0 {
      output = [zero, 0x2e] + [UInt8](repeating: zero, count: -point) + digits
    } else {
      output = [digits[0], 0x2e]
      output += digits.count > 1 ? digits[1...] : [zero]
      let power = point - 1
      output += Array((power < 0 ? "e-" : "e+").utf8)
      output += Array(String(power.magnitude).utf8)
    }
    return sign + String(decoding: output, as: UTF8.self)
  }

  // MARK: Bignums

  /// The largest bignum, in bytes, written as a decimal number. Larger ones
  /// stay tagged byte strings: the conversion is quadratic.
  static let maximumFoldedBignumBytes = 256

  /// The decimal value of a tag 2 or tag 3 bignum when it is one the parser
  /// would produce from that decimal: beyond the 64-bit range and without a
  /// leading zero byte.
  static func foldedBignum<Bytes: Collection>(tag: UInt64, magnitude: Bytes) -> String?
  where Bytes.Element == UInt8 {
    guard tag == 2 || tag == 3, magnitude.count > 8, magnitude.count <= maximumFoldedBignumBytes,
      magnitude.first != 0
    else { return nil }
    var number = BigMagnitude(bigEndianBytes: magnitude)
    if tag == 3 { number.addOne() }
    return (tag == 3 ? "-" : "") + number.decimal
  }
}

/// A non-negative integer of any size, just capable enough to convert
/// bignums between bytes and decimal digits.
struct BigMagnitude {
  /// Base 2^32 limbs, least significant first, without high zero limbs.
  private var limbs: [UInt32] = []

  init() {}

  init<Bytes: Collection>(bigEndianBytes bytes: Bytes) where Bytes.Element == UInt8 {
    var limb: UInt32 = 0
    var shift: UInt32 = 0
    for byte in bytes.reversed() {
      limb |= UInt32(byte) << shift
      shift += 8
      if shift == 32 {
        limbs.append(limb)
        limb = 0
        shift = 0
      }
    }
    if shift > 0 { limbs.append(limb) }
    normalize()
  }

  private mutating func normalize() {
    while limbs.last == 0 { limbs.removeLast() }
  }

  var isZero: Bool { limbs.isEmpty }

  /// The value when it fits in 64 bits.
  var uint64: UInt64? {
    switch limbs.count {
    case 0: 0
    case 1: UInt64(limbs[0])
    case 2: UInt64(limbs[1]) << 32 | UInt64(limbs[0])
    default: nil
    }
  }

  /// Replaces the value with `value * factor + addend`.
  mutating func multiply(by factor: UInt32, adding addend: UInt32) {
    var carry = UInt64(addend)
    for index in limbs.indices {
      let product = UInt64(limbs[index]) * UInt64(factor) + carry
      limbs[index] = UInt32(truncatingIfNeeded: product)
      carry = product >> 32
    }
    if carry > 0 { limbs.append(UInt32(carry)) }
  }

  mutating func addOne() {
    for index in limbs.indices {
      if limbs[index] == UInt32.max {
        limbs[index] = 0
      } else {
        limbs[index] += 1
        return
      }
    }
    limbs.append(1)
  }

  /// Subtracts one. The value must not be zero.
  mutating func subtractOne() {
    for index in limbs.indices {
      if limbs[index] == 0 {
        limbs[index] = UInt32.max
      } else {
        limbs[index] -= 1
        break
      }
    }
    normalize()
  }

  /// Divides by `divisor` in place and returns the remainder.
  private mutating func divide(by divisor: UInt32) -> UInt32 {
    var remainder: UInt64 = 0
    for index in limbs.indices.reversed() {
      let dividend = remainder << 32 | UInt64(limbs[index])
      limbs[index] = UInt32(truncatingIfNeeded: dividend / UInt64(divisor))
      remainder = dividend % UInt64(divisor)
    }
    normalize()
    return UInt32(remainder)
  }

  /// Big-endian bytes without leading zeros; empty for zero.
  var bigEndianBytes: Data {
    var bytes = Data()
    for limb in limbs.reversed() {
      for shift in stride(from: 24, through: 0, by: -8) {
        let byte = UInt8(truncatingIfNeeded: limb >> UInt32(shift))
        if !bytes.isEmpty || byte != 0 { bytes.append(byte) }
      }
    }
    return bytes
  }

  var decimal: String {
    if isZero { return "0" }
    var remaining = self
    // Nine decimal digits at a time, least significant group first.
    var groups: [UInt32] = []
    while !remaining.isZero { groups.append(remaining.divide(by: 1_000_000_000)) }
    var output = ""
    for (position, group) in groups.reversed().enumerated() {
      let digits = String(group)
      if position > 0 { output += String(repeating: "0", count: 9 - digits.count) }
      output += digits
    }
    return output
  }
}
