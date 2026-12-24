import CBORLD
import CBORLDCOSE
import Foundation
import XCTest

/// A verifier that answers without looking, to observe what the message
/// layer decides before any cryptography runs.
private struct FixedVerifier: COSEVerifier {
  var result: COSEVerificationResult = .verified

  func verify(signature: Data, toBeSigned: Data, algorithm: COSEAlgorithm)
    -> COSEVerificationResult
  {
    result
  }
}

/// Structure, header, and policy checks that need no cryptography.
final class COSESign1StructureTests: XCTestCase {
  private let signature = Data(repeating: 0x5a, count: 64)

  /// Encodes `[protected, unprotected, payload, signature]`, by default
  /// with `{1: -7}` protected.
  private func encodedMessage(
    protected: Data = hex("a10126"),
    unprotected: CBORItem = [:],
    payload: CBORItem = .bytes(Vectors.content),
    signature: CBORItem? = nil,
    tag: UInt64? = 18
  ) throws -> Data {
    let body: CBORItem = [
      .bytes(protected), unprotected, payload, signature ?? .bytes(self.signature),
    ]
    return try (tag.map { .tagged($0, body) } ?? body).encoded()
  }

  private func protected(_ map: CBORItem) throws -> Data {
    try map.encoded()
  }

  // MARK: Decoding

  func testDecodesRFC9052AppendixC21() throws {
    let bytes = try Vectors.rfc9052C21Message.encoded()
    // "Size of binary file is 98 bytes" (RFC 9052 Appendix C.2.1).
    XCTAssertEqual(bytes.count, 98)

    let message = try COSESign1(decoding: bytes)
    XCTAssertTrue(message.isTagged)
    XCTAssertEqual(message.headers.protectedBytes, hex("a10126"))
    XCTAssertEqual(message.headers.protected.algorithm, .es256)
    XCTAssertEqual(message.headers.algorithm, .es256)
    XCTAssertTrue(message.headers.isAlgorithmProtected)
    XCTAssertEqual(message.headers.unprotected.keyIdentifier, Data("11".utf8))
    XCTAssertEqual(message.headers.keyIdentifier, Data("11".utf8))
    XCTAssertNil(message.headers.critical)
    XCTAssertNil(message.headers.contentType)
    XCTAssertEqual(message.payload, Vectors.content)
    XCTAssertEqual(message.signature, Vectors.rfc9052C21Signature)

    XCTAssertEqual(try message.encoded(), bytes)
    XCTAssertEqual(try message.encoded(tagged: false), bytes.dropFirst())
  }

  func testSignatureInputMatchesPublishedToBeSigned() throws {
    // Sig_structure with an empty external_aad (RFC 9052 section 4.4).
    let plain = try COSESign1(decoding: Vectors.signPass03.cbor)
    XCTAssertEqual(try plain.signatureInput(), Vectors.signPass03.toBeSigned)

    // The tag is not part of the signature input.
    let tagged = try COSESign1(decoding: try Vectors.rfc9052C21Message.encoded())
    XCTAssertEqual(try tagged.signatureInput(), Vectors.signPass03.toBeSigned)

    let external = try COSESign1(decoding: Vectors.signPass02.cbor)
    XCTAssertEqual(
      try external.signatureInput(externalAAD: Vectors.signPass02External),
      Vectors.signPass02.toBeSigned)

    for example in [Vectors.ecdsaSig01, Vectors.ecdsaSig02, Vectors.ecdsaSig03, Vectors.eddsaSig01]
    {
      XCTAssertEqual(
        try COSESign1(decoding: example.cbor).signatureInput(), example.toBeSigned)
    }
  }

  func testEmptyProtectedMapSignsAsZeroLengthByteString() throws {
    // sign-pass-01: the message carries h'a0' and the published ToBeSign
    // has a zero-length body_protected.
    let message = try COSESign1(decoding: Vectors.signPass01.cbor)
    XCTAssertEqual(message.headers.protectedBytes, hex("a0"))
    XCTAssertTrue(message.headers.protected.isEmpty)
    XCTAssertEqual(message.headers.protectedBytesForSignature, Data())
    XCTAssertEqual(try message.signatureInput(), Vectors.signPass01.toBeSigned)
    XCTAssertEqual(message.headers.algorithm, .es256)
    XCTAssertFalse(message.headers.isAlgorithmProtected)
    // The original bytes survive a re-encode.
    XCTAssertEqual(try message.encoded(), Vectors.signPass01.cbor)

    let zeroLength = try COSESign1(decoding: try encodedMessage(protected: Data()))
    XCTAssertEqual(zeroLength.headers.protectedBytes, Data())
    XCTAssertTrue(zeroLength.headers.protected.isEmpty)
    XCTAssertEqual(try zeroLength.signatureInput(), Vectors.signPass01.toBeSigned)
  }

  func testBuiltEmptyProtectedMapSerialisesAsZeroLengthByteString() throws {
    let headers = try COSEHeaders(protected: COSEHeaderMap())
    XCTAssertEqual(headers.protectedBytes, Data())
    let message = COSESign1(headers: headers, payload: Data(), signature: signature)
    XCTAssertEqual(try message.encoded().prefix(3), hex("d28440"))

    let withAlgorithm = try COSEHeaders(protected: COSEHeaderMap(algorithm: .es256))
    XCTAssertEqual(withAlgorithm.protectedBytes, hex("a10126"))
  }

  func testUntaggedMessageDecodes() throws {
    let message = try COSESign1(decoding: Vectors.signPass03.cbor)
    XCTAssertFalse(message.isTagged)
    XCTAssertEqual(try message.encoded(), Vectors.signPass03.cbor)
    XCTAssertEqual(try message.encoded(tagged: true), try Vectors.rfc9052C21Message.encoded())
  }

  func testDetachedPayloadDecodesAsNil() throws {
    let message = try COSESign1(decoding: try encodedMessage(payload: .null))
    XCTAssertNil(message.payload)
    XCTAssertEqual(try message.encoded(), try encodedMessage(payload: .null))
    assertCOSEError(.missingDetachedPayload, try message.signatureInput())
    XCTAssertEqual(
      try message.signatureInput(detachedPayload: Vectors.content),
      Vectors.signPass03.toBeSigned)

    let embedded = try COSESign1(decoding: try encodedMessage())
    assertCOSEError(
      .unexpectedDetachedPayload, try embedded.signatureInput(detachedPayload: Vectors.content))
  }

  func testWrongTagIsRefused() throws {
    // sign-fail-01: tag 998.
    assertCOSEError(.unexpectedTag, try COSESign1(decoding: Vectors.signFail01))
    assertCOSEError(.unexpectedTag, try COSESign1(decoding: try encodedMessage(tag: 0)))
    // The CWT tag belongs to CWT.decodeSign1.
    assertCOSEError(.unexpectedTag, try COSESign1(decoding: try encodedMessage(tag: 61)))
    // Tag 18 twice.
    let nested = try CBORItem.tagged(18, try CBORItem.decode(try encodedMessage())).encoded()
    assertCOSEError(.unexpectedTag, try COSESign1(decoding: nested))
  }

  func testOtherCOSEStructuresAreUnsupported() throws {
    for tag: UInt64 in [98, 96, 16, 97, 17, 19] {
      assertCOSEError(.unsupportedStructure, try COSESign1(decoding: try encodedMessage(tag: tag)))
    }
    // RFC 8392 Appendix A.4 without its CWT tag is a tagged COSE_Mac0.
    assertCOSEError(
      .unsupportedStructure, try COSESign1(decoding: Vectors.rfc8392A4MACedCWT.dropFirst(2)))

    // Untagged COSE_Sign: the fourth element is an array of signatures.
    let sign: CBORItem = [
      .bytes(Data()), [:], .bytes(Vectors.content),
      [[.bytes(hex("a10126")), [:], .bytes(signature)]],
    ]
    assertCOSEError(.unsupportedStructure, try COSESign1(decoding: try sign.encoded()))

    // Untagged COSE_Encrypt0: three elements.
    let encrypt0: CBORItem = [
      .bytes(hex("a10101")), [5: .bytes(Data(count: 12))], .bytes(signature),
    ]
    assertCOSEError(.unsupportedStructure, try COSESign1(decoding: try encrypt0.encoded()))

    // Untagged COSE_Mac: five elements ending in recipients.
    let mac: CBORItem = [
      .bytes(hex("a10105")), [:], .bytes(Vectors.content), .bytes(Data(count: 32)), [],
    ]
    assertCOSEError(.unsupportedStructure, try COSESign1(decoding: try mac.encoded()))
  }

  func testUnsupportedStructureErrorIsClear() throws {
    XCTAssertThrowsError(try COSESign1(decoding: try encodedMessage(tag: 98))) { error in
      XCTAssertEqual(
        (error as? COSEError)?.message, "Unsupported COSE structure: COSE_Sign (tag 98).")
    }
  }

  func testWrongArrayLengthIsMalformed() throws {
    for body: CBORItem in [
      [],
      [.bytes(hex("a10126")), [:]],
      [1, 2, 3],
      [.bytes(hex("a10126")), [:], .bytes(Vectors.content), .bytes(signature), 0],
      [1, 2, 3, 4, 5, 6],
    ] {
      assertCOSEError(.malformedMessage, try COSESign1(decoding: try body.encoded()))
      assertCOSEError(
        .malformedMessage, try COSESign1(decoding: try CBORItem.tagged(18, body).encoded()))
    }
  }

  func testWrongElementTypesAreMalformed() throws {
    assertCOSEError(.malformedMessage, try COSESign1(decoding: try CBORItem.map([]).encoded()))
    assertCOSEError(.malformedMessage, try COSESign1(decoding: try CBORItem.text("x").encoded()))

    // The protected header as a bare map instead of a byte string.
    let bareMap: CBORItem = [[1: -7], [:], .bytes(Vectors.content), .bytes(signature)]
    assertCOSEError(.malformedMessage, try COSESign1(decoding: try bareMap.encoded()))

    assertCOSEError(.malformedMessage, try COSESign1(decoding: try encodedMessage(unprotected: [])))
    assertCOSEError(
      .malformedMessage,
      try COSESign1(decoding: try encodedMessage(payload: "This is the content.")))
    assertCOSEError(
      .malformedMessage, try COSESign1(decoding: try encodedMessage(payload: .undefined)))
    assertCOSEError(
      .malformedMessage, try COSESign1(decoding: try encodedMessage(signature: .null)))
    assertCOSEError(
      .malformedMessage, try COSESign1(decoding: try encodedMessage(signature: "sig")))
  }

  func testMalformedCBORIsRefused() throws {
    let bytes = try encodedMessage()
    XCTAssertThrowsError(try COSESign1(decoding: bytes.dropLast())) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    XCTAssertThrowsError(try COSESign1(decoding: bytes + [0x00])) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    XCTAssertThrowsError(try COSESign1(decoding: Data())) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
  }

  // MARK: Limits

  func testDecodingLimitsAreHonoured() throws {
    let bytes = try encodedMessage()
    XCTAssertThrowsError(
      try COSESign1(decoding: bytes, limits: .init(maximumInputBytes: bytes.count - 1))
    ) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .resourceLimit)
    }
    XCTAssertNoThrow(
      try COSESign1(decoding: bytes, limits: .init(maximumInputBytes: bytes.count)))

    // The limits reach into the protected header, which is decoded
    // separately: here a header value nested deeper than allowed.
    let deep = try encodedMessage(protected: try protected([1: -7, -70000: [[[[0]]]]]))
    XCTAssertNoThrow(try COSESign1(decoding: deep))
    XCTAssertThrowsError(try COSESign1(decoding: deep, limits: .init(maximumNestingDepth: 3))) {
      error in
      XCTAssertEqual((error as? CBORLDError)?.code, .resourceLimit)
    }
  }

  func testIndefiniteLengthIsRefusedByDefault() throws {
    // 0x9f ... 0xff: the same four elements in an indefinite-length array.
    var bytes = Data([0xd2, 0x9f])
    bytes.append(try encodedMessage(tag: nil).dropFirst())
    bytes.append(0xff)
    XCTAssertThrowsError(try COSESign1(decoding: bytes)) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    let message = try COSESign1(decoding: bytes, limits: .init())
    XCTAssertEqual(message.payload, Vectors.content)
    XCTAssertEqual(try message.signatureInput(), Vectors.signPass03.toBeSigned)
  }

  // MARK: Headers

  func testLabelInBothBucketsIsRefused() throws {
    let bytes = try encodedMessage(unprotected: [1: -7])
    assertCOSEError(.duplicateHeaderLabel, try COSESign1(decoding: bytes))
    assertCOSEError(.duplicateHeaderLabel, try COSESign1(decoding: bytes, limits: .init()))

    let kid = try encodedMessage(
      protected: try protected([1: -7, 4: .bytes(Data("a".utf8))]),
      unprotected: [4: .bytes(Data("b".utf8))])
    assertCOSEError(.duplicateHeaderLabel, try COSESign1(decoding: kid))

    let text = try encodedMessage(
      protected: try protected([1: -7, "x": 1]), unprotected: ["x": 2])
    assertCOSEError(.duplicateHeaderLabel, try COSESign1(decoding: text))

    assertCOSEError(
      .duplicateHeaderLabel,
      try COSEHeaders(
        protected: COSEHeaderMap(algorithm: .es256),
        unprotected: COSEHeaderMap(algorithm: .es256)))
  }

  func testLabelRepeatedInOneBucketIsRefused() throws {
    // {4: 'a', 4: 'b'} in the unprotected bucket.
    let unprotected = CBORItem.map([
      .init(key: 4, value: .bytes(Data("a".utf8))),
      .init(key: 4, value: .bytes(Data("b".utf8))),
    ])
    // The strict limits catch it in the CBOR decoder ...
    XCTAssertThrowsError(try COSESign1(decoding: try encodedMessage(unprotected: unprotected))) {
      error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    // ... and the header check catches it under any limits.
    assertCOSEError(
      .malformedHeader,
      try COSESign1(decoding: try encodedMessage(unprotected: unprotected), limits: .init()))

    // {1: -7, 1: -35} in the protected bucket.
    let repeated = try encodedMessage(protected: hex("a2012601" + "3822"))
    assertCOSEError(.malformedHeader, try COSESign1(decoding: repeated, limits: .init()))
    XCTAssertThrowsError(try COSESign1(decoding: repeated))
  }

  func testCritMustBeProtected() throws {
    let bytes = try encodedMessage(unprotected: [2: [-70000], -70000: 1])
    assertCOSEError(.invalidCriticalHeader, try COSESign1(decoding: bytes))
    assertCOSEError(
      .invalidCriticalHeader,
      try COSEHeaders(
        protected: COSEHeaderMap(algorithm: .es256),
        unprotected: COSEHeaderMap(critical: [4], keyIdentifier: Data("11".utf8))))
  }

  func testCritMustListProtectedLabels() throws {
    // The listed label is absent.
    assertCOSEError(
      .invalidCriticalHeader,
      try COSESign1(decoding: try encodedMessage(protected: try protected([1: -7, 2: [-70000]]))))
    // The listed label is only in the unprotected bucket.
    assertCOSEError(
      .invalidCriticalHeader,
      try COSESign1(
        decoding: try encodedMessage(
          protected: try protected([1: -7, 2: [-70000]]), unprotected: [-70000: 1])))
    // crit must not be empty and must hold labels.
    assertCOSEError(
      .malformedHeader,
      try COSESign1(decoding: try encodedMessage(protected: try protected([1: -7, 2: []]))))
    assertCOSEError(
      .malformedHeader,
      try COSESign1(
        decoding: try encodedMessage(protected: try protected([1: -7, 2: [.bytes(Data())]]))))
    assertCOSEError(
      .malformedHeader,
      try COSESign1(decoding: try encodedMessage(protected: try protected([1: -7, 2: 4]))))
  }

  func testProtectedHeaderMustBeAnEncodedMap() throws {
    // An encoded array.
    assertCOSEError(
      .malformedHeader, try COSESign1(decoding: try encodedMessage(protected: hex("80"))))
    // An encoded integer.
    assertCOSEError(
      .malformedHeader, try COSESign1(decoding: try encodedMessage(protected: hex("01"))))
    // A map followed by another item.
    XCTAssertThrowsError(try COSESign1(decoding: try encodedMessage(protected: hex("a1012600")))) {
      error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    // A truncated map.
    XCTAssertThrowsError(try COSESign1(decoding: try encodedMessage(protected: hex("a101")))) {
      error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }
    // A key that is not a label.
    assertCOSEError(
      .malformedHeader,
      try COSESign1(decoding: try encodedMessage(protected: try protected([.bytes(Data([1])): -7])))
    )
    assertCOSEError(
      .malformedHeader, try COSESign1(decoding: try encodedMessage(unprotected: [1.5: 0])))
    // An integer label outside the Int64 range.
    assertCOSEError(
      .malformedHeader,
      try COSESign1(decoding: try encodedMessage(unprotected: [.unsigned(UInt64.max): 0])))
  }

  func testCommonHeaderParameterTypesAreChecked() throws {
    let invalid: [CBORItem] = [
      [1: .bytes(Data([0x26]))],  // alg
      [1: 1.5],
      [1: [-7]],
      [3: -1],  // content type
      [3: .bytes(Data())],
      [3: ""],
      [3: " application/cwt"],
      [3: "application/cwt\n"],
      [4: "11"],  // kid
      [4: 11],
      [5: "iv"],  // IV
      [6: 0],  // Partial IV
      [5: .bytes(Data(count: 12)), 6: .bytes(Data(count: 2))],
    ]
    for map in invalid {
      assertCOSEError(
        .malformedHeader, try COSESign1(decoding: try encodedMessage(protected: try protected(map)))
      )
      if map[1] == nil {
        assertCOSEError(
          .malformedHeader, try COSESign1(decoding: try encodedMessage(unprotected: map)))
      }
      assertCOSEError(.malformedHeader, try COSEHeaderMap(map))
    }
  }

  func testCountersignatureHeadersAreUnsupported() throws {
    for label: Int64 in [7, 9, 11, 12] {
      let unprotected: CBORItem = .map([.init(key: CBORItem(label), value: .bytes(signature))])
      assertCOSEError(
        .unsupportedStructure, try COSESign1(decoding: try encodedMessage(unprotected: unprotected))
      )
    }
  }

  func testTypedAndRawHeaderAccess() throws {
    let bytes = try encodedMessage(
      protected: try protected([1: -7, 3: 61, 2: [-70000], -70000: "critical"]),
      unprotected: [4: .bytes(Data("kid".utf8)), "note": [1, 2], -70001: true])
    let headers = try COSESign1(decoding: bytes).headers

    XCTAssertEqual(headers.algorithm, .es256)
    XCTAssertEqual(headers.contentType, .coapContentFormat(61))
    XCTAssertEqual(headers.critical, [-70000])
    XCTAssertEqual(headers.keyIdentifier, Data("kid".utf8))

    XCTAssertEqual(headers.protected.labels, [1, 3, 2, -70000])
    XCTAssertEqual(headers.unprotected.labels, [4, "note", -70001])
    XCTAssertEqual(headers.protected[-70000], "critical")
    XCTAssertEqual(headers[-70000], "critical")
    XCTAssertEqual(headers["note"], [1, 2])
    XCTAssertEqual(headers.unprotected[-70001], true)
    XCTAssertNil(headers.protected[4])
    XCTAssertNil(headers[99])
    XCTAssertEqual(headers.unprotected.entries.map(\.label), [4, "note", -70001])

    let media = try COSEHeaderMap([3: "application/cwt"])
    XCTAssertEqual(media.contentType, .mediaType("application/cwt"))

    let other = try COSEHeaderMap([1: -257])
    XCTAssertEqual(other.algorithm, .other(-257))
    XCTAssertEqual(other.algorithm?.name, "-257")
    XCTAssertEqual(try COSEHeaderMap([1: "HSS-LMS"]).algorithm, .other("HSS-LMS"))
  }

  func testHeaderMapBuilder() throws {
    let map = try COSEHeaderMap(
      algorithm: .edDSA,
      critical: [-70000],
      contentType: .mediaType("application/cwt"),
      keyIdentifier: Data("kid".utf8),
      additional: [-70000: 1, "x": "y"])
    XCTAssertEqual(
      map.item,
      [1: -8, 2: [-70000], 3: "application/cwt", 4: .bytes(Data("kid".utf8)), -70000: 1, "x": "y"])
    XCTAssertTrue(COSEHeaderMap().isEmpty)
    assertCOSEError(.malformedHeader, try COSEHeaderMap(algorithm: .es256, additional: [1: -7]))
    assertCOSEError(.malformedHeader, try COSEHeaderMap(critical: []))
  }

  func testTextLabelsCompareByBytes() throws {
    // U+00E9 and "e" + U+0301 are canonically equivalent but different
    // labels.
    let composed = "\u{e9}"
    let decomposed = "e\u{301}"
    XCTAssertEqual(composed, decomposed)
    XCTAssertNotEqual(COSELabel.text(composed), COSELabel.text(decomposed))

    let map = try COSEHeaderMap(
      .map([
        .init(key: .text(composed), value: 1),
        .init(key: .text(decomposed), value: 2),
      ]))
    XCTAssertEqual(map[.text(composed)], 1)
    XCTAssertEqual(map[.text(decomposed)], 2)
  }

  // MARK: Verification policy

  func testUnknownCriticalHeaderIsNotChecked() throws {
    let bytes = try encodedMessage(
      protected: try protected([1: -7, 2: [-70000, "ext"], -70000: 1, "ext": 2]))
    let message = try COSESign1(decoding: bytes)

    XCTAssertEqual(
      message.verify(with: FixedVerifier()),
      .notChecked(.unknownCriticalHeaders([-70000, "ext"])))
    XCTAssertEqual(
      message.verify(
        with: FixedVerifier(), options: .init(understoodCriticalLabels: [-70000])),
      .notChecked(.unknownCriticalHeaders(["ext"])))
    XCTAssertEqual(
      message.verify(
        with: FixedVerifier(), options: .init(understoodCriticalLabels: [-70000, "ext"])),
      .verified)
  }

  func testCriticalCommonHeadersAreUnderstood() throws {
    let bytes = try encodedMessage(
      protected: try protected([1: -7, 2: [1, 3, 4], 3: 0, 4: .bytes(Data("11".utf8))]))
    XCTAssertEqual(try COSESign1(decoding: bytes).verify(with: FixedVerifier()), .verified)

    // IV is not processed here, so a critical IV is not understood.
    let iv = try encodedMessage(
      protected: try protected([1: -7, 2: [5], 5: .bytes(Data(count: 12))]))
    XCTAssertEqual(
      try COSESign1(decoding: iv).verify(with: FixedVerifier()),
      .notChecked(.unknownCriticalHeaders([5])))
  }

  func testAlgorithmMustBePresentAndProtected() throws {
    let none = try COSESign1(decoding: try encodedMessage(protected: Data()))
    XCTAssertEqual(none.verify(with: FixedVerifier()), .notChecked(.missingAlgorithm))
    XCTAssertEqual(
      none.verify(with: FixedVerifier(), options: .init(allowsUnprotectedAlgorithm: true)),
      .notChecked(.missingAlgorithm))

    let unprotected = try COSESign1(
      decoding: try encodedMessage(protected: Data(), unprotected: [1: -7]))
    XCTAssertEqual(unprotected.verify(with: FixedVerifier()), .notChecked(.algorithmNotProtected))
    XCTAssertEqual(
      unprotected.verify(
        with: FixedVerifier(), options: .init(allowsUnprotectedAlgorithm: true)),
      .verified)
  }

  func testDetachedPayloadMustBeSuppliedExactlyWhenDetached() throws {
    let detached = try COSESign1(decoding: try encodedMessage(payload: .null))
    XCTAssertEqual(detached.verify(with: FixedVerifier()), .notChecked(.missingDetachedPayload))
    XCTAssertEqual(
      detached.verify(with: FixedVerifier(), detachedPayload: Vectors.content), .verified)

    let embedded = try COSESign1(decoding: try encodedMessage())
    XCTAssertEqual(
      embedded.verify(with: FixedVerifier(), detachedPayload: Vectors.content),
      .notChecked(.unexpectedDetachedPayload))
  }

  func testVerifierResultIsReturnedUnchanged() throws {
    let message = try COSESign1(decoding: try encodedMessage())
    XCTAssertEqual(
      message.verify(with: FixedVerifier(result: .invalidSignature)), .invalidSignature)
    XCTAssertEqual(
      message.verify(with: FixedVerifier(result: .notChecked(.unsupportedAlgorithm(.es256)))),
      .notChecked(.unsupportedAlgorithm(.es256)))
    XCTAssertFalse(COSEVerificationResult.invalidSignature.isVerified)
    XCTAssertFalse(COSEVerificationResult.notChecked(.missingAlgorithm).isVerified)
    XCTAssertTrue(COSEVerificationResult.verified.isVerified)
  }

  // MARK: Signing with a custom signer

  private struct FixedSigner: COSESigner {
    var algorithm: COSEAlgorithm = .other(-70000)

    func sign(_ toBeSigned: Data) throws -> Data {
      toBeSigned
    }
  }

  func testSignWritesTheSignersAlgorithmIntoTheProtectedHeader() throws {
    let message = try COSESign1.sign(
      payload: Vectors.content,
      unprotected: COSEHeaderMap(keyIdentifier: Data("11".utf8)),
      signer: FixedSigner(algorithm: .es256))
    XCTAssertEqual(message.headers.protectedBytes, hex("a10126"))
    XCTAssertTrue(message.headers.isAlgorithmProtected)
    // The stand-in signer returns its input, which is the Sig_structure.
    XCTAssertEqual(message.signature, Vectors.signPass03.toBeSigned)
    XCTAssertEqual(try message.signatureInput(), Vectors.signPass03.toBeSigned)

    let untagged = try COSESign1.sign(
      payload: Vectors.content, tagged: false, signer: FixedSigner())
    XCTAssertFalse(untagged.isTagged)
    XCTAssertEqual(untagged.headers.algorithm, .other(-70000))
    XCTAssertEqual(try COSESign1(decoding: try untagged.encoded()), untagged)
  }

  func testSignRefusesConflictingHeaders() throws {
    assertCOSEError(
      .algorithmMismatch,
      try COSESign1.sign(
        payload: Vectors.content,
        protected: COSEHeaderMap(algorithm: .es384),
        signer: FixedSigner(algorithm: .es256)))
    assertCOSEError(
      .duplicateHeaderLabel,
      try COSESign1.sign(
        payload: Vectors.content,
        unprotected: COSEHeaderMap(algorithm: .es256),
        signer: FixedSigner(algorithm: .es256)))
    assertCOSEError(
      .invalidCriticalHeader,
      try COSESign1.sign(
        payload: Vectors.content,
        protected: COSEHeaderMap(critical: [-70000]),
        signer: FixedSigner()))
  }

  /// The command-line tool and the MCP server print these, so the wording
  /// that tells "wrong" from "not checked" is part of the behavior.
  func testVerificationResultsDescribeThemselves() {
    XCTAssertEqual(COSEVerificationResult.verified.description, "verified")
    XCTAssertEqual(COSEVerificationResult.invalidSignature.description, "invalid signature")
    let issues: [(COSEVerificationIssue, String)] = [
      (.missingAlgorithm, "the message has no alg header parameter"),
      (.algorithmNotProtected, "alg is not in the protected header"),
      (.unsupportedAlgorithm(.es256), "unsupported algorithm ES256"),
      (.keyAlgorithmMismatch("wrong curve"), "key and algorithm do not match: wrong curve"),
      (.keyOperationNotPermitted(.verify), "the key's key_ops does not permit verify"),
      (.keyRejected("not on the curve"), "key rejected: not on the curve"),
      (.missingDetachedPayload, "the payload is detached and was not supplied"),
      (
        .unexpectedDetachedPayload,
        "a detached payload was supplied but the message carries its own"
      ),
      (
        .unknownCriticalHeaders([-70000, "ext"]),
        "critical header parameters not understood: -70000, \"ext\""
      ),
      (.cryptographyUnavailable, "no cryptography provider is available on this platform"),
      (
        .signatureInputUnavailable("too large"),
        "the signature input could not be built: too large"
      ),
    ]
    for (issue, text) in issues {
      XCTAssertEqual(issue.description, text)
      XCTAssertEqual(COSEVerificationResult.notChecked(issue).description, "not checked: \(text)")
      XCTAssertFalse(COSEVerificationResult.notChecked(issue).isVerified)
    }
  }
}
