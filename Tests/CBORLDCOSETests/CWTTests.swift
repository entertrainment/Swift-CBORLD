import CBORLD
import CBORLDCOSE
import Foundation
import XCTest

final class CWTTests: XCTestCase {
  private func date(_ seconds: TimeInterval) -> Date {
    Date(timeIntervalSince1970: seconds)
  }

  // MARK: Claims

  /// RFC 8392 Appendix A.1: Example CWT Claims Set.
  func testRFC8392ExampleClaimsSet() throws {
    let claims = try CWTClaims(decoding: Vectors.rfc8392A1Claims)
    XCTAssertEqual(claims.issuer, "coap://as.example.com")
    XCTAssertEqual(claims.subject, "erikw")
    XCTAssertEqual(claims.audience, ["coap://light.example.com"])
    XCTAssertEqual(claims.expiration, date(1_444_064_944))
    XCTAssertEqual(claims.notBefore, date(1_443_944_944))
    XCTAssertEqual(claims.issuedAt, date(1_443_944_944))
    XCTAssertEqual(claims.cwtID, hex("0b71"))
    XCTAssertEqual(claims.claimKeys, [1, 2, 3, 4, 5, 6, 7])
    XCTAssertEqual(claims[4], 1_444_064_944)
    XCTAssertEqual(try claims.item.encoded(), Vectors.rfc8392A1Claims)
  }

  /// RFC 8392 Appendix A.7: a floating-point `iat`.
  func testFloatingPointNumericDate() throws {
    let claims = try CWTClaims(decoding: Vectors.rfc8392A7Claims)
    XCTAssertEqual(claims.issuedAt, date(1_443_944_944.5))
    XCTAssertNil(claims.issuer)
    XCTAssertNil(claims.expiration)
    XCTAssertEqual(claims.claimKeys, [6])
    XCTAssertEqual(claims.validate(at: date(0)), .valid)

    let float = try CWTClaims([4: 100.5, 5: 10.25])
    XCTAssertEqual(float.expiration, date(100.5))
    XCTAssertEqual(float.notBefore, date(10.25))
    XCTAssertEqual(try CWTClaims([5: -1]).notBefore, date(-1))
  }

  func testUnknownClaimsAreKept() throws {
    let claims = try CWTClaims([1: "iss", 8: [1: 2], "scope": "read", -70000: [1, 2]])
    XCTAssertEqual(claims.issuer, "iss")
    XCTAssertEqual(claims[8], [1: 2])
    XCTAssertEqual(claims["scope"], "read")
    XCTAssertEqual(claims[-70000], [1, 2])
    XCTAssertNil(claims[9])
    XCTAssertEqual(claims.claimKeys, [1, 8, "scope", -70000])
  }

  func testAudienceMayBeAnArray() throws {
    XCTAssertEqual(try CWTClaims([3: "one"]).audience, ["one"])
    XCTAssertEqual(try CWTClaims([3: ["one", "two"]]).audience, ["one", "two"])
    XCTAssertNil(try CWTClaims([:]).audience)
    assertCOSEError(.invalidClaims, try CWTClaims([3: ["one", 2]]))
    assertCOSEError(.invalidClaims, try CWTClaims([3: 1]))
  }

  func testInvalidClaimsAreRefused() throws {
    let invalid: [CBORItem] = [
      [],  // not a map
      "claims",
      [1: 1],  // iss
      [2: .bytes(Data())],  // sub
      [4: "1444064944"],  // exp
      [4: .tagged(1, 1_444_064_944)],  // tagged NumericDate (RFC 8392 section 5)
      [4: .float(CBORFloat(Double.nan))],
      [4: .float(CBORFloat(Double.infinity))],
      [5: .float(CBORFloat(-Double.infinity))],
      [5: true],
      [6: nil],
      [7: "0b71"],  // cti
      [.bytes(Data()): 1],  // key that is no claim key
      [1.5: 1],
    ]
    for item in invalid {
      assertCOSEError(.invalidClaims, try CWTClaims(item))
    }

    // A tagged claims set that is not a COSE message.
    assertCOSEError(.invalidClaims, try CWTClaims(.tagged(55799, [:])))

    // A repeated claim key, under limits that let the CBOR decoder pass it.
    let repeated = CBORItem.map([.init(key: 4, value: 1), .init(key: 4, value: 2)])
    assertCOSEError(
      .invalidClaims, try CWTClaims(decoding: try repeated.encoded(), limits: .init()))
    XCTAssertThrowsError(try CWTClaims(decoding: try repeated.encoded())) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    XCTAssertThrowsError(try CWTClaims(decoding: Data())) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
  }

  func testNestedCWTIsUnsupported() throws {
    // A payload that is itself a tagged COSE message (RFC 8392 section 7.2
    // step 6).
    assertCOSEError(
      .unsupportedStructure, try CWTClaims(decoding: Vectors.rfc8392A3SignedCWT))
    assertCOSEError(
      .unsupportedStructure, try CWTClaims(decoding: Vectors.rfc8392A4MACedCWT))
    for tag: UInt64 in [16, 17, 18, 96, 97, 98] {
      assertCOSEError(.unsupportedStructure, try CWTClaims(.tagged(tag, [])))
    }
  }

  // MARK: Validity window

  func testValidityWindow() throws {
    let claims = try CWTClaims(decoding: Vectors.rfc8392A1Claims)
    let notBefore = date(1_443_944_944)
    let expiration = date(1_444_064_944)

    XCTAssertEqual(
      claims.validate(at: date(1_443_944_943)), .notYetValid(notBefore: notBefore))
    // nbf is inclusive, exp is exclusive (RFC 7519 sections 4.1.4, 4.1.5).
    XCTAssertEqual(claims.validate(at: notBefore), .valid)
    XCTAssertEqual(claims.validate(at: date(1_444_064_943)), .valid)
    XCTAssertEqual(claims.validate(at: expiration), .expired(expiration: expiration))
    XCTAssertEqual(claims.validate(at: date(1_444_064_945)), .expired(expiration: expiration))
    XCTAssertEqual(claims.validate(), .expired(expiration: expiration))

    XCTAssertTrue(claims.validate(at: notBefore).isValid)
    XCTAssertFalse(claims.validate(at: expiration).isValid)
    XCTAssertFalse(claims.validate(at: date(0)).isValid)
  }

  func testLeewayWidensBothEnds() throws {
    let claims = try CWTClaims([4: 2000, 5: 1000])
    XCTAssertEqual(claims.validate(at: date(990)), .notYetValid(notBefore: date(1000)))
    XCTAssertEqual(claims.validate(at: date(990), leeway: 9), .notYetValid(notBefore: date(1000)))
    XCTAssertEqual(claims.validate(at: date(990), leeway: 10), .valid)
    XCTAssertEqual(claims.validate(at: date(2000)), .expired(expiration: date(2000)))
    XCTAssertEqual(claims.validate(at: date(2009), leeway: 10), .valid)
    XCTAssertEqual(
      claims.validate(at: date(2010), leeway: 10), .expired(expiration: date(2000)))
    // A leeway that is not a number never makes a token valid.
    XCTAssertFalse(claims.validate(at: date(1500), leeway: .nan).isValid)
  }

  func testAbsentClaimsAreNotChecked() throws {
    XCTAssertEqual(try CWTClaims([:]).validate(at: date(0)), .valid)
    XCTAssertEqual(try CWTClaims([4: 2000]).validate(at: date(-5)), .valid)
    XCTAssertEqual(try CWTClaims([5: 1000]).validate(at: date(1e12)), .valid)
    // iat is informational.
    XCTAssertEqual(try CWTClaims([6: 5000]).validate(at: date(0)), .valid)
    // exp before nbf: never valid, and expiry is reported first.
    let inverted = try CWTClaims([4: 1000, 5: 2000])
    XCTAssertEqual(inverted.validate(at: date(1500)), .expired(expiration: date(1000)))
    XCTAssertEqual(inverted.validate(at: date(500)), .notYetValid(notBefore: date(2000)))
  }

  func testExtremeNumericDatesDoNotTrap() throws {
    let huge = try CWTClaims([4: .unsigned(UInt64.max), 5: .negative(UInt64.max)])
    XCTAssertEqual(huge.validate(at: date(0)), .valid)
    let tiny = try CWTClaims([4: 1e300, 5: -1e300])
    XCTAssertEqual(tiny.validate(), .valid)
    let past = try CWTClaims([4: -1e300])
    XCTAssertFalse(past.validate().isValid)
    XCTAssertFalse(past.validate().description.isEmpty)
  }

  // MARK: CWT tag

  func testCWTTagWrapper() throws {
    let plain = try CWT.decodeSign1(Vectors.rfc8392A3SignedCWT)
    XCTAssertEqual(plain.payload, Vectors.rfc8392A1Claims)

    // 61(18([...]))
    let tagged = try CWT.decodeSign1(hex("d83d") + Vectors.rfc8392A3SignedCWT)
    XCTAssertEqual(tagged, plain)

    // An untagged COSE_Sign1 is a CWT when the context says so.
    let untagged = try CWT.decodeSign1(Vectors.rfc8392A3SignedCWT.dropFirst())
    XCTAssertFalse(untagged.isTagged)
    XCTAssertEqual(untagged.payload, plain.payload)

    // The CWT tag must be followed by a COSE tag (RFC 8392 section 7.2).
    assertCOSEError(
      .unexpectedTag, try CWT.decodeSign1(hex("d83d") + Vectors.rfc8392A3SignedCWT.dropFirst()))
    assertCOSEError(
      .unexpectedTag, try CWT.decodeSign1(hex("d83dd83d") + Vectors.rfc8392A3SignedCWT))
    assertCOSEError(
      .unexpectedTag,
      try CWT.decodeSign1(hex("d83dd903e6") + Vectors.rfc8392A3SignedCWT.dropFirst()))

    // COSESign1 itself does not take the CWT tag.
    assertCOSEError(
      .unexpectedTag, try COSESign1(decoding: hex("d83d") + Vectors.rfc8392A3SignedCWT))
  }

  /// RFC 8392 Appendix A.4 is `61(17([...]))`, a MACed CWT.
  func testMACedCWTIsUnsupported() throws {
    assertCOSEError(.unsupportedStructure, try CWT.decodeSign1(Vectors.rfc8392A4MACedCWT))
    XCTAssertThrowsError(try CWT.decodeSign1(Vectors.rfc8392A4MACedCWT)) { error in
      XCTAssertEqual(
        (error as? COSEError)?.message, "Unsupported COSE structure: COSE_Mac0 (tag 17).")
    }
  }
}
