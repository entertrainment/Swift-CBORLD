import CBORLD
import Foundation

/// The JSON rendering of a ``CBORItem`` that the `cbor_decode` tool returns.
///
/// Every JSON value in the rendering maps back to exactly one kind of CBOR
/// item, so the tree can be read without guessing:
///
/// | CBOR item | JSON |
/// | - | - |
/// | integer within ±(2^53 − 1) | a JSON number |
/// | any other integer | `{"int": "<decimal digits>"}` |
/// | text string | a JSON string |
/// | byte string | `{"bytes": "<lowercase hex>"}` |
/// | array | a JSON array |
/// | map | `{"map": [[key, value], …]}`, in encoded order |
/// | tag | `{"tag": <number>, "value": <content>}` |
/// | `false`, `true`, `null` | `false`, `true`, `null` |
/// | `undefined` | `{"undefined": true}` |
/// | other simple value | `{"simple": <number>}` |
/// | float | `{"float": <number>, "width": 16, 32, or 64, "bits": "<hex>"}` |
///
/// A JSON number is therefore always a CBOR integer, a JSON string always a
/// text string, and a JSON object always one of the wrappers above. Maps are
/// arrays of pairs because CBOR map keys need not be strings or unique and
/// their order is significant to the encoding. A float carries its encoded
/// width and exact IEEE 754 bit pattern; `float` is the string `"NaN"`,
/// `"Infinity"`, or `"-Infinity"` when JSON has no number for the value. A
/// tag number above 2^53 − 1 is a decimal string.
///
/// The rendering does not record whether an integer, length, or tag used a
/// longer encoding than necessary, or whether a string or container was
/// indefinite-length, because ``CBORItem`` does not keep either.
enum CBORItemJSON {
  /// The largest integer every JSON reader keeps exact: 2^53 − 1.
  static let maximumSafeInteger: UInt64 = 9_007_199_254_740_991

  static func json(_ item: CBORItem) -> JSONValue {
    switch item {
    case .unsigned(let value):
      return value <= maximumSafeInteger
        ? .integer(Int64(value)) : ["int": .string(String(value))]
    case .negative(let argument):
      // The integer is -1 - argument, which reaches -2^64.
      if argument < maximumSafeInteger { return .integer(-1 - Int64(argument)) }
      return [
        "int": .string(argument == .max ? "-18446744073709551616" : "-\(argument + 1)")
      ]
    case .bytes(let bytes):
      return ["bytes": .string(ByteText.hex(bytes))]
    case .text(let text):
      return .string(text)
    case .array(let items):
      return .array(items.map(json))
    case .map(let pairs):
      return ["map": .array(pairs.map { .array([json($0.key), json($0.value)]) })]
    case .tagged(let tag, let content):
      return ["tag": number(tag), "value": json(content)]
    case .bool(let value):
      return .bool(value)
    case .null:
      return .null
    case .undefined:
      return ["undefined": true]
    case .simple(let value):
      return ["simple": .integer(Int64(value))]
    case .float(let float):
      let value = float.value
      let rendered: JSONValue
      if value.isNaN {
        rendered = "NaN"
      } else if value.isInfinite {
        rendered = value < 0 ? "-Infinity" : "Infinity"
      } else {
        rendered = .number(value)
      }
      let digits = Int(float.width.rawValue) / 4
      let bits = String(float.bits, radix: 16)
      return [
        "float": rendered,
        "width": .integer(Int64(float.width.rawValue)),
        "bits": .string(String(repeating: "0", count: max(0, digits - bits.count)) + bits),
      ]
    }
  }

  /// An unsigned number as a JSON number when that is exact, else a decimal
  /// string.
  static func number(_ value: UInt64) -> JSONValue {
    value <= maximumSafeInteger ? .integer(Int64(value)) : .string(String(value))
  }
}
