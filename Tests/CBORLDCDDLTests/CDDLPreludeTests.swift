import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// Every name of the standard prelude, RFC 8610 Appendix D, Figure 14.
final class CDDLPreludeTests: XCTestCase {
  private static let samples: [(label: String, item: CBORItem)] = [
    ("unsigned", 7),
    ("negative", -7),
    ("bytes", bytes(1, 2)),
    ("text", "t"),
    ("array", [1]),
    ("map", ["k": 1]),
    ("false", false),
    ("true", true),
    ("null", nil),
    ("undefined", .undefined),
    ("simple", .simple(16)),
    ("float16", float16(1.5)),
    ("float32", float32(1.5)),
    ("float64", float64(1.5)),
    ("tag0", .tagged(0, "2026-12-24T00:00:00Z")),
    ("tag1int", .tagged(1, 1_798_070_400)),
    ("tag1float", .tagged(1, 1.5)),
    ("tag2", .tagged(2, bytes(1, 0))),
    ("tag3", .tagged(3, bytes(1, 0))),
    ("tag4", .tagged(4, [-2, 27315])),
    ("tag4big", .tagged(4, [-2, .tagged(2, bytes(1))])),
    ("tag5", .tagged(5, [-1, 3])),
    ("tag21", .tagged(21, bytes(1))),
    ("tag22", .tagged(22, [1])),
    ("tag23", .tagged(23, "x")),
    ("tag24", .tagged(24, bytes(0x01))),
    ("tag32", .tagged(32, "http://example.com")),
    ("tag33", .tagged(33, "AQ")),
    ("tag34", .tagged(34, "AQ==")),
    ("tag35", .tagged(35, "a+")),
    ("tag36", .tagged(36, "MIME-Version: 1.0")),
    ("tag55799", .tagged(55799, [1])),
  ]

  /// For each prelude name, exactly which samples it must accept.
  private static let expectations: [(name: String, accepts: Set<String>)] = [
    ("any", Set(samples.map(\.label))),
    ("uint", ["unsigned"]),
    ("nint", ["negative"]),
    ("int", ["unsigned", "negative"]),
    ("bstr", ["bytes"]),
    ("bytes", ["bytes"]),
    ("tstr", ["text"]),
    ("text", ["text"]),
    ("tdate", ["tag0"]),
    ("time", ["tag1int", "tag1float"]),
    ("number", ["unsigned", "negative", "float16", "float32", "float64"]),
    ("biguint", ["tag2"]),
    ("bignint", ["tag3"]),
    ("bigint", ["tag2", "tag3"]),
    ("integer", ["unsigned", "negative", "tag2", "tag3"]),
    ("unsigned", ["unsigned", "tag2"]),
    ("decfrac", ["tag4", "tag4big"]),
    ("bigfloat", ["tag5"]),
    ("eb64url", ["tag21"]),
    ("eb64legacy", ["tag22"]),
    ("eb16", ["tag23"]),
    ("encoded-cbor", ["tag24"]),
    ("uri", ["tag32"]),
    ("b64url", ["tag33"]),
    ("b64legacy", ["tag34"]),
    ("regexp", ["tag35"]),
    ("mime-message", ["tag36"]),
    ("cbor-any", ["tag55799"]),
    ("float16", ["float16"]),
    ("float32", ["float32"]),
    ("float64", ["float64"]),
    ("float16-32", ["float16", "float32"]),
    ("float32-64", ["float32", "float64"]),
    ("float", ["float16", "float32", "float64"]),
    ("false", ["false"]),
    ("true", ["true"]),
    ("bool", ["false", "true"]),
    ("nil", ["null"]),
    ("null", ["null"]),
    ("undefined", ["undefined"]),
  ]

  func testEveryPreludeNameAcceptsExactlyItsItems() throws {
    // Figure 14 has 40 rules.
    XCTAssertEqual(Self.expectations.count, 40)
    XCTAssertEqual(Set(Self.expectations.map(\.name)).count, 40)
    let schema = try CDDLSchema("root = any")
    for (name, accepts) in Self.expectations {
      for (label, item) in Self.samples {
        let result = schema.validate(item, rule: name)
        XCTAssertEqual(
          result.isValid, accepts.contains(label),
          "\(name) against \(label): \(result.errors.map(\.description))")
        if !result.isValid {
          XCTAssertEqual(result.errors.first?.kind, .mismatch, "\(name) against \(label)")
        }
      }
    }
  }

  func testPreludeNamesAreUsableFromRules() {
    for (name, accepts) in Self.expectations {
      for (label, item) in Self.samples where accepts.contains(label) {
        assertValid("root = [\(name)]", [item])
      }
    }
  }

  func testTaggedPreludeTypesCheckTheirContent() {
    assertInvalid("a = tdate", .tagged(0, 5))
    assertInvalid("a = time", .tagged(1, "x"))
    assertInvalid("a = biguint", .tagged(2, "x"))
    assertInvalid("a = bignint", .tagged(3, 5))
    assertInvalid("a = decfrac", .tagged(4, [1]))
    assertInvalid("a = decfrac", .tagged(4, [1.5, 2]))
    assertInvalid("a = decfrac", .tagged(4, [1, 2, 3]))
    assertInvalid("a = bigfloat", .tagged(5, ["x", 2]))
    assertValid("a = bigfloat", .tagged(5, [1, .tagged(3, bytes(1))]))
    assertInvalid("a = encoded-cbor", .tagged(24, "x"))
    assertInvalid("a = uri", .tagged(32, bytes(1)))
    assertInvalid("a = b64url", .tagged(33, 1))
    assertInvalid("a = b64legacy", .tagged(34, 1))
    assertInvalid("a = regexp", .tagged(35, 1))
    assertInvalid("a = mime-message", .tagged(36, 1))
    assertValid("a = eb64url", .tagged(21, ["anything": 1]))
    assertValid("a = cbor-any", .tagged(55799, .tagged(55799, 1)))
  }

  func testIntegerRangeOfThePrelude() {
    assertValid("a = uint", .unsigned(.max))
    assertValid("a = nint", .negative(.max))
    assertValid("a = int", .negative(0))
    assertInvalid("a = uint", .negative(0))
    assertInvalid("a = nint", .unsigned(0))
  }

  func testFloatsAreDistinguishedByEncodedWidth() {
    // 1.5 is exact in every width; only the width it was encoded in counts.
    assertValid("a = float16", float16(1.5))
    assertInvalid("a = float16", float32(1.5))
    assertInvalid("a = float16", float64(1.5))
    assertValid("a = float32", float32(1.5))
    assertInvalid("a = float32", float16(1.5))
    assertValid("a = float64", float64(1.5))
    assertInvalid("a = float64", float32(1.5))
    // Decoded bytes keep their width.
    let half = try? CBORItem.decode(Data([0xf9, 0x3e, 0x00]))
    let double = try? CBORItem.decode(Data([0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]))
    assertValid("a = float16", half ?? .undefined)
    assertValid("a = float64", double ?? .undefined)
    assertInvalid("a = float16", double ?? .undefined)
    // A float literal matches the value in any width.
    for item in [float16(1.5), float32(1.5), float64(1.5)] { assertValid("a = 1.5", item) }
    // NaN and the infinities are floats.
    assertValid("a = float", .float(CBORFloat(Double.nan)))
    assertValid("a = float", .float(CBORFloat(Double.infinity)))
    assertInvalid("a = float", 1)
  }

  func testPreludeMismatchesAreNamedAfterThePreludeType() {
    let errors = assertInvalid("a = { n: number }", ["n": "x"])
    XCTAssertEqual(errors.map(\.description), ["/n: expected number, found text \"x\" [rule a]"])
  }
}
