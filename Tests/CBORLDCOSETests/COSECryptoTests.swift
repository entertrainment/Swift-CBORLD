import CBORLD
import CBORLDCOSE
import Foundation
import XCTest

#if canImport(CryptoKit)

  /// Published signatures checked with CryptoKit.
  final class COSEPublishedVectorTests: XCTestCase {
    private func key(_ key: Vectors.RFC9052Key) throws -> COSEKey {
      let set = try COSEKeySet(Vectors.rfc9052C71KeySet)
      return try XCTUnwrap(set.keys(withIdentifier: Data(key.kid.utf8)).first)
    }

    /// RFC 9052 Appendix C.2.1 (Single ECDSA Signature) verified with the
    /// key of Appendix C.7.1 whose kid is "11".
    func testRFC9052AppendixC21Verifies() throws {
      let bytes = try Vectors.rfc9052C21Message.encoded()
      XCTAssertEqual(bytes.count, 98)
      let message = try COSESign1(decoding: bytes)
      let kid = try XCTUnwrap(message.headers.keyIdentifier)
      XCTAssertEqual(kid, Data("11".utf8))

      let keySet = try COSEKeySet(decoding: try Vectors.rfc9052C71KeySet.encoded())
      let candidates = keySet.keys(withIdentifier: kid)
      XCTAssertEqual(candidates.count, 1)
      let key = try XCTUnwrap(candidates.first)
      XCTAssertFalse(key.hasPrivateKey)

      XCTAssertEqual(message.verify(key: key), .verified)
      XCTAssertEqual(message.verify(with: CryptoKitCOSEVerifier(key: key)), .verified)

      // The private key of Appendix C.7.2 verifies it as well.
      let privateSet = try COSEKeySet(Vectors.rfc9052C72KeySet)
      let privateKey = try XCTUnwrap(privateSet.keys(withIdentifier: kid).first)
      XCTAssertTrue(privateKey.hasPrivateKey)
      XCTAssertEqual(message.verify(key: privateKey), .verified)

      // Every other key of the set fails as an invalid signature or, for
      // the P-521 key, as a mismatch.
      XCTAssertEqual(message.verify(key: try self.key(Vectors.meriadoc)), .invalidSignature)
      XCTAssertEqual(message.verify(key: try self.key(Vectors.peregrin)), .invalidSignature)
      guard
        case .notChecked(.keyAlgorithmMismatch) = message.verify(key: try self.key(Vectors.bilbo))
      else { return XCTFail("Expected a key and algorithm mismatch") }
    }

    /// RFC 8392 Appendix A.3 (signed CWT, ES256) verified with the key of
    /// Appendix A.2.3, and its claims checked against Appendix A.1.
    func testRFC8392AppendixA3Verifies() throws {
      let key = try COSEKey(decoding: Vectors.rfc8392A23Key)
      XCTAssertEqual(key.keyIdentifier, Data("AsymmetricECDSA256".utf8))
      XCTAssertEqual(key.algorithm, .es256)

      let message = try CWT.decodeSign1(Vectors.rfc8392A3SignedCWT)
      XCTAssertTrue(message.isTagged)
      XCTAssertEqual(message.headers.protectedBytes, hex("a10126"))
      XCTAssertEqual(message.headers.keyIdentifier, key.keyIdentifier)
      XCTAssertEqual(message.verify(key: key), .verified)
      XCTAssertEqual(message.verify(key: try XCTUnwrap(key.publicKey)), .verified)
      XCTAssertEqual(try message.encoded(), Vectors.rfc8392A3SignedCWT)

      // The payload is the claims set of Appendix A.1, byte for byte.
      let payload = try XCTUnwrap(message.payload)
      XCTAssertEqual(payload, Vectors.rfc8392A1Claims)

      let claims = try CWTClaims(decoding: payload)
      XCTAssertEqual(claims.issuer, "coap://as.example.com")
      XCTAssertEqual(claims.subject, "erikw")
      XCTAssertEqual(claims.audience, ["coap://light.example.com"])
      XCTAssertEqual(claims.expiration, Date(timeIntervalSince1970: 1_444_064_944))
      XCTAssertEqual(claims.notBefore, Date(timeIntervalSince1970: 1_443_944_944))
      XCTAssertEqual(claims.issuedAt, Date(timeIntervalSince1970: 1_443_944_944))
      XCTAssertEqual(claims.cwtID, hex("0b71"))
      XCTAssertEqual(claims.claimKeys, [1, 2, 3, 4, 5, 6, 7])

      XCTAssertEqual(claims.validate(at: Date(timeIntervalSince1970: 1_444_000_000)), .valid)
      XCTAssertEqual(
        claims.validate(at: Date(timeIntervalSince1970: 1_444_064_944)),
        .expired(expiration: Date(timeIntervalSince1970: 1_444_064_944)))

      // The same message inside the CWT tag.
      let tagged = try CWT.decodeSign1(hex("d83d") + Vectors.rfc8392A3SignedCWT)
      XCTAssertEqual(tagged, message)
      XCTAssertEqual(tagged.verify(key: key), .verified)

      // The key "11" of RFC 9052 did not sign it.
      let other = try COSEKeySet(Vectors.rfc9052C71KeySet).keys(withIdentifier: Data("11".utf8))
      XCTAssertEqual(message.verify(key: try XCTUnwrap(other.first)), .invalidSignature)
    }

    /// cose-wg/Examples sign1-tests.
    func testWorkingGroupSign1Tests() throws {
      let key = try self.key(Vectors.eleven)

      // sign-pass-01: alg is unprotected, so it is refused unless allowed.
      let pass01 = try COSESign1(decoding: Vectors.signPass01.cbor)
      XCTAssertEqual(pass01.verify(key: key), .notChecked(.algorithmNotProtected))
      XCTAssertEqual(
        pass01.verify(key: key, options: .init(allowsUnprotectedAlgorithm: true)), .verified)

      // sign-pass-02: external data.
      let pass02 = try COSESign1(decoding: Vectors.signPass02.cbor)
      XCTAssertEqual(pass02.verify(key: key, externalAAD: Vectors.signPass02External), .verified)
      XCTAssertEqual(pass02.verify(key: key), .invalidSignature)
      XCTAssertEqual(
        pass02.verify(key: key, externalAAD: Vectors.signPass02External.dropLast()),
        .invalidSignature)

      // sign-pass-03: untagged.
      let pass03 = try COSESign1(decoding: Vectors.signPass03.cbor)
      XCTAssertEqual(pass03.verify(key: key), .verified)
      XCTAssertEqual(
        pass03.verify(key: key, externalAAD: Vectors.signPass02External), .invalidSignature)

      // sign-fail-02: altered payload.
      let fail02 = try COSESign1(decoding: Vectors.signFail02)
      XCTAssertEqual(fail02.verify(key: key), .invalidSignature)
    }

    /// cose-wg/Examples ecdsa-examples and eddsa-examples.
    func testWorkingGroupAlgorithmExamples() throws {
      // ES256, P-256, with a protected content type.
      let es256 = try COSESign1(decoding: Vectors.ecdsaSig01.cbor)
      XCTAssertEqual(es256.headers.contentType, .coapContentFormat(0))
      XCTAssertEqual(es256.verify(key: try key(Vectors.eleven)), .verified)

      // ES384, P-384.
      let p384 = try COSEKey(
        curve: .p384, x: Vectors.p384X, y: Vectors.p384Y, keyIdentifier: Data("P384".utf8))
      let es384 = try COSESign1(decoding: Vectors.ecdsaSig02.cbor)
      XCTAssertEqual(es384.headers.algorithm, .es384)
      XCTAssertEqual(es384.signature.count, 96)
      XCTAssertEqual(es384.verify(key: p384), .verified)

      // ES512, P-521.
      let es512 = try COSESign1(decoding: Vectors.ecdsaSig03.cbor)
      XCTAssertEqual(es512.headers.algorithm, .es512)
      XCTAssertEqual(es512.signature.count, 132)
      XCTAssertEqual(es512.verify(key: try key(Vectors.bilbo)), .verified)

      // EdDSA, Ed25519, from the public key alone and from the private key
      // alone.
      let eddsa = try COSESign1(decoding: Vectors.eddsaSig01.cbor)
      XCTAssertEqual(eddsa.headers.algorithm, .edDSA)
      XCTAssertEqual(
        eddsa.verify(key: try COSEKey(curve: .ed25519, x: Vectors.ed25519X)), .verified)
      XCTAssertEqual(
        eddsa.verify(key: try COSEKey(curve: .ed25519, x: nil, d: Vectors.ed25519D)), .verified)
      XCTAssertEqual(
        eddsa.verify(key: try COSEKey(curve: .ed25519, x: Vectors.ed25519D)), .invalidSignature)
    }

    /// The pairing of algorithm and curve is this package's policy:
    /// ecdsa-sig-04 is ES512 over a P-256 key, which RFC 9053 permits and
    /// this package reports as a mismatch instead of verifying.
    func testUnpairedAlgorithmAndCurveIsAMismatch() throws {
      let message = try COSESign1(decoding: Vectors.ecdsaSig04.cbor)
      XCTAssertEqual(message.headers.algorithm, .es512)
      XCTAssertEqual(try message.signatureInput(), Vectors.ecdsaSig04.toBeSigned)
      guard case .notChecked(.keyAlgorithmMismatch) = message.verify(key: try key(Vectors.eleven))
      else { return XCTFail("Expected a key and algorithm mismatch") }
    }

    /// eddsa-sig-02 uses Ed448, which is not implemented.
    func testEd448IsUnsupported() throws {
      let message = try COSESign1(decoding: Vectors.eddsaSig02)
      XCTAssertEqual(message.headers.algorithm, .edDSA)
      XCTAssertEqual(message.signature.count, 114)
      let ed448: CBORItem = [1: 1, -1: 7, -2: .bytes(Vectors.ed448X)]
      assertCOSEError(.unsupportedKey, try COSEKey(ed448))
      // An Ed25519 key is the wrong key and the signature has the wrong
      // length for it.
      XCTAssertEqual(
        message.verify(key: try COSEKey(curve: .ed25519, x: Vectors.ed25519X)), .invalidSignature)
    }
  }

  /// Signing and verifying with fresh keys.
  final class COSESigningTests: XCTestCase {
    private let algorithms: [COSEAlgorithm] = [.es256, .es384, .es512, .edDSA]
    private let signatureLengths: [COSEAlgorithm: Int] = [
      .es256: 64, .es384: 96, .es512: 132, .edDSA: 64,
    ]
    private let payload = Data("payload".utf8)

    private func signed(
      _ algorithm: COSEAlgorithm,
      key: COSEKey? = nil
    ) throws -> (message: COSESign1, key: COSEKey) {
      let key = try key ?? COSEKey.generate(for: algorithm)
      return (try COSESign1.sign(payload: payload, key: key), key)
    }

    func testRoundTripForEveryAlgorithm() throws {
      XCTAssertTrue(COSESign1.isCryptographyAvailable)
      for algorithm in algorithms {
        let key = try COSEKey.generate(for: algorithm, keyIdentifier: Data("k1".utf8))
        XCTAssertEqual(key.algorithm, algorithm)
        XCTAssertEqual(key.curve.signatureAlgorithm, algorithm)

        let message = try COSESign1.sign(
          payload: payload,
          protected: COSEHeaderMap(contentType: .mediaType("text/plain")),
          unprotected: COSEHeaderMap(keyIdentifier: key.keyIdentifier),
          key: key)
        XCTAssertEqual(message.headers.protected.algorithm, algorithm, algorithm.name)
        XCTAssertEqual(message.signature.count, signatureLengths[algorithm], algorithm.name)
        XCTAssertEqual(message.payload, payload)

        // Through the wire, verified with the public key only.
        let publicKey = try COSEKey(decoding: try XCTUnwrap(key.publicKey).encoded())
        XCTAssertFalse(publicKey.hasPrivateKey)
        for tagged in [true, false] {
          let decoded = try COSESign1(decoding: try message.encoded(tagged: tagged))
          XCTAssertEqual(decoded.isTagged, tagged)
          XCTAssertEqual(decoded.headers.contentType, .mediaType("text/plain"))
          XCTAssertEqual(decoded.headers.keyIdentifier, Data("k1".utf8))
          XCTAssertEqual(decoded.verify(key: publicKey), .verified, algorithm.name)
          XCTAssertEqual(decoded.verify(key: key), .verified, algorithm.name)
        }
      }
    }

    func testTamperedPayloadIsInvalid() throws {
      for algorithm in algorithms {
        let (message, key) = try signed(algorithm)
        var altered = payload
        altered[0] ^= 0x01
        let tampered = COSESign1(
          headers: message.headers, payload: altered, signature: message.signature)
        XCTAssertEqual(tampered.verify(key: key), .invalidSignature, algorithm.name)

        let truncated = COSESign1(
          headers: message.headers, payload: payload.dropLast(), signature: message.signature)
        XCTAssertEqual(truncated.verify(key: key), .invalidSignature, algorithm.name)
      }
    }

    func testTamperedProtectedHeaderIsInvalid() throws {
      for algorithm in algorithms {
        let (message, key) = try signed(algorithm)
        // The same alg, plus a content type the signer never saw.
        let altered = try COSEHeaders(
          protected: COSEHeaderMap(algorithm: algorithm, contentType: .coapContentFormat(0)),
          unprotected: message.headers.unprotected)
        XCTAssertNotEqual(altered.protectedBytes, message.headers.protectedBytes)
        let tampered = COSESign1(
          headers: altered, payload: message.payload, signature: message.signature)
        XCTAssertEqual(tampered.verify(key: key), .invalidSignature, algorithm.name)

        // The same map in a longer encoding: {1: alg} with the key written
        // in two bytes. The signature covers bytes, not the parsed map.
        var longer = Data([0xa1, 0x18, 0x01])
        longer.append(message.headers.protectedBytes.dropFirst(2))
        let reencoded = try COSEHeaders(
          protectedBytes: longer, unprotected: message.headers.unprotected)
        XCTAssertEqual(reencoded.protected, message.headers.protected)
        let reencodedMessage = COSESign1(
          headers: reencoded, payload: message.payload, signature: message.signature)
        XCTAssertEqual(reencodedMessage.verify(key: key), .invalidSignature, algorithm.name)
      }
    }

    func testTamperedSignatureIsInvalid() throws {
      for algorithm in algorithms {
        let (message, key) = try signed(algorithm)
        for index in [0, message.signature.count / 2, message.signature.count - 1] {
          var altered = message.signature
          altered[index] ^= 0x01
          let tampered = COSESign1(
            headers: message.headers, payload: message.payload, signature: altered)
          XCTAssertEqual(tampered.verify(key: key), .invalidSignature, algorithm.name)
        }
      }
    }

    func testSignatureOfWrongLengthIsInvalid() throws {
      for algorithm in algorithms {
        let (message, key) = try signed(algorithm)
        let candidates: [Data] = [
          Data(),
          message.signature.dropLast(),
          message.signature + Data([0x00]),
          Data([0x00]) + message.signature,
          Data(repeating: 0, count: message.signature.count),
        ]
        for signature in candidates {
          let tampered = COSESign1(
            headers: message.headers, payload: message.payload, signature: signature)
          XCTAssertEqual(tampered.verify(key: key), .invalidSignature, algorithm.name)
        }
      }
    }

    func testWrongKeyIsInvalid() throws {
      for algorithm in algorithms {
        let (message, _) = try signed(algorithm)
        let other = try COSEKey.generate(for: algorithm)
        XCTAssertEqual(message.verify(key: other), .invalidSignature, algorithm.name)
      }
    }

    func testDetachedPayload() throws {
      for algorithm in algorithms {
        let key = try COSEKey.generate(for: algorithm)
        let message = try COSESign1.sign(payload: payload, detached: true, key: key)
        XCTAssertNil(message.payload)

        let decoded = try COSESign1(decoding: try message.encoded())
        XCTAssertNil(decoded.payload)
        XCTAssertEqual(decoded.verify(key: key, detachedPayload: payload), .verified)
        XCTAssertEqual(decoded.verify(key: key), .notChecked(.missingDetachedPayload))
        XCTAssertEqual(
          decoded.verify(key: key, detachedPayload: Data("other".utf8)), .invalidSignature)
        // An empty payload is a payload, not a missing one.
        XCTAssertEqual(decoded.verify(key: key, detachedPayload: Data()), .invalidSignature)

        // Supplying a payload for a message that carries one is refused
        // rather than resolved one way or the other.
        let embedded = try COSESign1.sign(payload: payload, key: key)
        XCTAssertEqual(
          embedded.verify(key: key, detachedPayload: payload),
          .notChecked(.unexpectedDetachedPayload))
      }
    }

    func testExternalAADMismatchIsInvalid() throws {
      let aad = Data("context".utf8)
      for algorithm in algorithms {
        let key = try COSEKey.generate(for: algorithm)
        let message = try COSESign1.sign(payload: payload, externalAAD: aad, key: key)
        XCTAssertEqual(message.verify(key: key, externalAAD: aad), .verified)
        XCTAssertEqual(message.verify(key: key), .invalidSignature)
        XCTAssertEqual(
          message.verify(key: key, externalAAD: Data("Context".utf8)), .invalidSignature)

        let plain = try COSESign1.sign(payload: payload, key: key)
        XCTAssertEqual(plain.verify(key: key, externalAAD: aad), .invalidSignature)
      }
    }

    func testAlgorithmAndCurveMismatchIsNotChecked() throws {
      for algorithm in algorithms {
        let (message, _) = try signed(algorithm)
        for other in algorithms where other != algorithm {
          // Keys without an alg restriction, so that only the curve
          // decides.
          let generated = try COSEKey.generate(for: other)
          let key = try COSEKey(curve: generated.curve, x: generated.x, y: generated.y)
          guard case .notChecked(.keyAlgorithmMismatch) = message.verify(key: key) else {
            return XCTFail("\(algorithm.name) message with a \(key.curve) key")
          }
        }
      }
    }

    func testKeyAlgorithmRestrictionIsEnforced() throws {
      let generated = try COSEKey.generate(for: .es256)
      let message = try COSESign1.sign(payload: payload, key: generated)
      // A P-256 key that claims to be for EdDSA.
      let restricted = try COSEKey(
        curve: .p256, x: generated.x, y: generated.y, algorithm: .edDSA)
      guard case .notChecked(.keyAlgorithmMismatch) = message.verify(key: restricted) else {
        return XCTFail("Expected a key and algorithm mismatch")
      }
      // A P-256 key restricted to an algorithm this module does not know.
      let unknown = try COSEKey(
        curve: .p256, x: generated.x, y: generated.y, algorithm: .other(-257))
      guard case .notChecked(.keyAlgorithmMismatch) = message.verify(key: unknown) else {
        return XCTFail("Expected a key and algorithm mismatch")
      }
    }

    func testKeyOperationsAreEnforced() throws {
      let generated = try COSEKey.generate(for: .es256)
      let message = try COSESign1.sign(payload: payload, key: generated)

      func publicKey(_ operations: [COSEKeyOperation]) throws -> COSEKey {
        try COSEKey(curve: .p256, x: generated.x, y: generated.y, keyOperations: operations)
      }
      XCTAssertEqual(message.verify(key: try publicKey([.verify])), .verified)
      XCTAssertEqual(message.verify(key: try publicKey([.sign, .verify])), .verified)
      XCTAssertEqual(
        message.verify(key: try publicKey([.sign])),
        .notChecked(.keyOperationNotPermitted(.verify)))
      // A text-string operation is not the registered integer.
      XCTAssertEqual(
        message.verify(key: try publicKey([COSEKeyOperation("verify")])),
        .notChecked(.keyOperationNotPermitted(.verify)))

      let verifyOnly = try COSEKey(
        curve: .p256, x: generated.x, y: generated.y, d: generated.d, keyOperations: [.verify])
      assertCOSEError(.keyNotUsable, try COSESign1.sign(payload: payload, key: verifyOnly))
      let signOnly = try COSEKey(
        curve: .p256, x: generated.x, y: generated.y, d: generated.d, keyOperations: [.sign])
      XCTAssertEqual(
        try COSESign1.sign(payload: payload, key: signOnly).verify(key: generated), .verified)
    }

    func testUnsupportedAlgorithmIsNotChecked() throws {
      let key = try COSEKey.generate(for: .es256)
      // PS256 (-37), RS256 (-257), ES256K (-47), HSS-LMS (-46), and a text
      // identifier.
      for label: COSELabel in [-37, -257, -47, -46, "ES256"] {
        let algorithm = COSEAlgorithm(label)
        let headers = try COSEHeaders(protected: COSEHeaderMap(algorithm: algorithm))
        let message = COSESign1(
          headers: headers, payload: payload, signature: Data(repeating: 1, count: 64))
        XCTAssertEqual(message.verify(key: key), .notChecked(.unsupportedAlgorithm(algorithm)))
        assertCOSEError(
          .unsupportedAlgorithm,
          try COSESign1.sign(payload: payload, key: key, algorithm: algorithm))
        assertCOSEError(.unsupportedAlgorithm, try COSEKey.generate(for: algorithm))
      }
    }

    func testUnknownCriticalHeaderIsNotCheckedBeforeTheSignature() throws {
      let key = try COSEKey.generate(for: .es256)
      let message = try COSESign1.sign(
        payload: payload,
        protected: COSEHeaderMap(critical: [-70000], additional: [-70000: "must understand"]),
        key: key)
      let decoded = try COSESign1(decoding: try message.encoded())
      XCTAssertEqual(decoded.verify(key: key), .notChecked(.unknownCriticalHeaders([-70000])))
      XCTAssertEqual(
        decoded.verify(key: key, options: .init(understoodCriticalLabels: [-70000])), .verified)
    }

    func testSigningNeedsAUsablePrivateKey() throws {
      let generated = try COSEKey.generate(for: .es256)
      let publicKey = try XCTUnwrap(generated.publicKey)
      assertCOSEError(.keyNotUsable, try COSESign1.sign(payload: payload, key: publicKey))
      assertCOSEError(.keyNotUsable, try CryptoKitCOSESigner(key: publicKey))

      // The wrong algorithm for the curve, and for the key's alg.
      assertCOSEError(
        .keyNotUsable, try COSESign1.sign(payload: payload, key: generated, algorithm: .es384))
      assertCOSEError(
        .keyNotUsable, try COSESign1.sign(payload: payload, key: generated, algorithm: .edDSA))

      // A public part that belongs to another private key.
      let other = try COSEKey.generate(for: .es256)
      let mixed = try COSEKey(curve: .p256, x: other.x, y: other.y, d: generated.d)
      assertCOSEError(.invalidKey, try COSESign1.sign(payload: payload, key: mixed))

      // A private key that is not a valid scalar.
      let zero = try COSEKey(curve: .p256, x: nil, d: Data(count: 32))
      assertCOSEError(.invalidKey, try COSESign1.sign(payload: payload, key: zero))

      // A private key alone is enough to sign and to verify.
      let privateOnly = try COSEKey(curve: .p256, x: nil, d: generated.d)
      let message = try COSESign1.sign(payload: payload, key: privateOnly)
      XCTAssertEqual(message.headers.algorithm, .es256)
      XCTAssertEqual(message.verify(key: publicKey), .verified)
      XCTAssertEqual(message.verify(key: privateOnly), .verified)
    }

    func testPointOffTheCurveIsRejectedNotInvalid() throws {
      for algorithm: COSEAlgorithm in [.es256, .es384, .es512] {
        let (message, signingKey) = try signed(algorithm)
        let curve = signingKey.curve
        let zero = Data(count: curve.fieldLength)
        var one = zero
        one[curve.fieldLength - 1] = 1
        // The signer's x with a y that is off by one bit.
        var wrongY = try XCTUnwrap(signingKey.y)
        wrongY[curve.fieldLength - 1] ^= 0x01

        let offCurve: [(x: Data?, y: Data)] = [
          (one, one), (zero, zero), (signingKey.x, wrongY),
          (Data(repeating: 0xff, count: curve.fieldLength), one),
        ]
        for point in offCurve {
          let key = try COSEKey(curve: curve, x: point.x, y: point.y)
          guard case .notChecked(.keyRejected) = message.verify(key: key) else {
            XCTFail("\(curve): expected the key to be rejected, got \(message.verify(key: key))")
            continue
          }
        }
      }
    }

    func testSignerAndVerifierTypes() throws {
      let key = try COSEKey.generate(for: .edDSA)
      let signer = try CryptoKitCOSESigner(key: key)
      XCTAssertEqual(signer.algorithm, .edDSA)
      let message = try COSESign1.sign(payload: payload, signer: signer)
      XCTAssertEqual(
        message.verify(with: CryptoKitCOSEVerifier(key: try XCTUnwrap(key.publicKey))), .verified)

      // The verifier checks the algorithm it is handed against its key.
      let verifier = CryptoKitCOSEVerifier(key: key)
      let toBeSigned = try message.signatureInput()
      XCTAssertEqual(
        verifier.verify(signature: message.signature, toBeSigned: toBeSigned, algorithm: .edDSA),
        .verified)
      guard
        case .notChecked(.keyAlgorithmMismatch) = verifier.verify(
          signature: message.signature, toBeSigned: toBeSigned, algorithm: .es256)
      else { return XCTFail("Expected a key and algorithm mismatch") }
    }

    func testSignedCWTRoundTrip() throws {
      let key = try COSEKey.generate(for: .edDSA)
      let claims: CBORItem = [1: "issuer", 4: 2_000_000_000, 5: 1_000_000_000, "scope": "read"]
      let message = try COSESign1.sign(payload: try claims.encoded(), key: key)
      let wire = try CBORItem.tagged(CWT.tag, message.item(tagged: true)).encoded()

      let decoded = try CWT.decodeSign1(wire)
      XCTAssertEqual(decoded.verify(key: key), .verified)
      let decodedClaims = try CWTClaims(decoding: try XCTUnwrap(decoded.payload))
      XCTAssertEqual(decodedClaims.issuer, "issuer")
      XCTAssertEqual(decodedClaims["scope"], "read")
      XCTAssertTrue(decodedClaims.validate(at: Date(timeIntervalSince1970: 1_500_000_000)).isValid)
    }
  }

#endif
