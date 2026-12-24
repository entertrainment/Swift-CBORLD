import CBORLD
import CBORLDCOSE
import Foundation
import XCTest

final class COSEKeyTests: XCTestCase {
  private let x32 = Data(repeating: 0x11, count: 32)
  private let y32 = Data(repeating: 0x22, count: 32)
  private let d32 = Data(repeating: 0x33, count: 32)

  // MARK: RFC example keys

  /// RFC 9052 Appendix C.7.1: four EC2 public keys.
  func testRFC9052PublicKeySet() throws {
    let bytes = try Vectors.rfc9052C71KeySet.encoded()
    // "Size of binary file is 481 bytes".
    XCTAssertEqual(bytes.count, 481)

    let set = try COSEKeySet(decoding: bytes)
    XCTAssertTrue(set.skipped.isEmpty)
    XCTAssertEqual(set.keys.count, 4)
    XCTAssertEqual(
      set.keys.map { $0.keyIdentifier.map { String(decoding: $0, as: UTF8.self) } },
      [
        "meriadoc.brandybuck@buckland.example", "11", "bilbo.baggins@hobbiton.example",
        "peregrin.took@tuckborough.example",
      ])
    XCTAssertEqual(set.keys.map(\.curve), [.p256, .p256, .p521, .p256])
    XCTAssertTrue(set.keys.allSatisfy { $0.keyType == .ec2 && !$0.hasPrivateKey })
    XCTAssertTrue(set.keys.allSatisfy { $0.algorithm == nil && $0.keyOperations == nil })

    let eleven = try XCTUnwrap(set.keys(withIdentifier: Data("11".utf8)).first)
    XCTAssertEqual(eleven.x, hex(Vectors.eleven.x))
    XCTAssertEqual(eleven.y, hex(Vectors.eleven.y))
    XCTAssertNil(eleven.d)
    XCTAssertEqual(eleven.labels, [-1, -2, -3, 1, 2])

    let bilbo = set.keys[2]
    XCTAssertEqual(bilbo.x?.count, 66)
    XCTAssertEqual(bilbo.y?.count, 66)

    XCTAssertTrue(set.keys(withIdentifier: Data("12".utf8)).isEmpty)
    XCTAssertEqual(try set.item.encoded(), bytes)
  }

  /// RFC 9052 Appendix C.7.2: four EC2 private keys and three shared
  /// secrets. The shared secrets are skipped, not fatal.
  func testRFC9052PrivateKeySet() throws {
    let bytes = try Vectors.rfc9052C72KeySet.encoded()
    // "Size of binary file is 816 bytes".
    XCTAssertEqual(bytes.count, 816)

    let set = try COSEKeySet(decoding: bytes)
    XCTAssertEqual(set.keys.count, 4)
    XCTAssertTrue(set.keys.allSatisfy(\.hasPrivateKey))
    XCTAssertEqual(set.skipped.map(\.index), [3, 5, 6])
    XCTAssertTrue(set.skipped.allSatisfy { $0.error.code == .unsupportedKey })

    let eleven = try XCTUnwrap(set.keys(withIdentifier: Data("11".utf8)).first)
    XCTAssertEqual(eleven.d, hex(Vectors.eleven.d))
    XCTAssertEqual(eleven.publicKey?.d, nil)
    XCTAssertEqual(eleven.publicKey?.x, eleven.x)
    XCTAssertEqual(eleven.publicKey?.labels, [1, 2, -1, -2, -3])
    XCTAssertEqual(set.keys[2].d?.count, 66)
  }

  /// RFC 8392 Appendix A.2.3: ECDSA P-256 key with an alg restriction.
  func testRFC8392ExampleKey() throws {
    let key = try COSEKey(decoding: Vectors.rfc8392A23Key)
    XCTAssertEqual(key.keyType, .ec2)
    XCTAssertEqual(key.curve, .p256)
    XCTAssertEqual(key.keyIdentifier, Data("AsymmetricECDSA256".utf8))
    XCTAssertEqual(key.algorithm, .es256)
    XCTAssertNil(key.keyOperations)
    XCTAssertEqual(
      key.x, hex("143329cce7868e416927599cf65a34f3ce2ffda55a7eca69ed8919a394d42f0f"))
    XCTAssertEqual(
      key.y, hex("60f7f1a780d8a783bfb7a2dd6b2796e8128dbbcef9d3d168db9529971a36e7b9"))
    XCTAssertEqual(
      key.d, hex("6c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858bc206c19"))
    XCTAssertEqual(key.labels, [-4, -3, -2, -1, 1, 2, 3])
    XCTAssertEqual(key[3], -7)

    XCTAssertNil(key.usageIssue(for: .es256, operation: .verify))
    XCTAssertNil(key.usageIssue(for: .es256, operation: .sign))
    XCTAssertNotNil(key.usageIssue(for: .es384, operation: .verify))
  }

  // MARK: Building and re-encoding

  func testBuildAndRoundTrip() throws {
    let key = try COSEKey(
      curve: .p256, x: x32, y: y32, d: d32,
      keyIdentifier: Data("kid".utf8), algorithm: .es256, keyOperations: [.sign, .verify])
    XCTAssertEqual(
      key.item,
      [
        1: 2, 2: .bytes(Data("kid".utf8)), 3: -7, 4: [1, 2],
        -1: 1, -2: .bytes(x32), -3: .bytes(y32), -4: .bytes(d32),
      ])
    let decoded = try COSEKey(decoding: try key.encoded())
    XCTAssertEqual(decoded.keyIdentifier, key.keyIdentifier)
    XCTAssertEqual(decoded.algorithm, .es256)
    XCTAssertEqual(decoded.keyOperations, [.sign, .verify])
    XCTAssertEqual(decoded.x, x32)
    XCTAssertEqual(decoded.y, y32)
    XCTAssertEqual(decoded.d, d32)

    let okp = try COSEKey(curve: .ed25519, x: x32)
    XCTAssertEqual(okp.keyType, .okp)
    XCTAssertEqual(okp.item, [1: 1, -1: 6, -2: .bytes(x32)])
    XCTAssertNil(okp.y)
    XCTAssertEqual(okp.publicKey, okp)

    let privateOnly = try COSEKey(curve: .ed25519, x: nil, d: d32)
    XCTAssertTrue(privateOnly.hasPrivateKey)
    XCTAssertNil(privateOnly.publicKey)
  }

  func testUnknownParametersAreKept() throws {
    let key = try COSEKey([1: 1, -1: 6, -2: .bytes(x32), -70000: "private use", "note": 1])
    XCTAssertEqual(key[-70000], "private use")
    XCTAssertEqual(key["note"], 1)
    XCTAssertEqual(key.labels, [1, -1, -2, -70000, "note"])
  }

  func testDescriptionLeavesOutThePrivateKey() throws {
    let key = try COSEKey(curve: .p256, x: x32, y: y32, d: d32, keyIdentifier: Data([0xab]))
    let secret = "33333333"
    XCTAssertEqual(key.description, "COSEKey(EC2 P-256, kid ab, private)")
    XCTAssertFalse(String(describing: key).contains(secret))
    XCTAssertFalse(String(reflecting: key).contains(secret))
    var dumped = ""
    dump(key, to: &dumped)
    XCTAssertFalse(dumped.contains(secret))
    // A dump prints storage addresses, which can hold any digits, so look
    // for the private key's 32 bytes rather than for one byte's value.
    XCTAssertFalse(dumped.contains("32 bytes"), dumped)
    XCTAssertFalse(dumped.contains("- 51\n"), dumped)  // 0x33 as a dumped byte
    for child in Mirror(reflecting: key).children {
      XCTAssertNotEqual(child.value as? Data, d32, child.label ?? "")
    }
    XCTAssertFalse("\(key)".contains(secret))
  }

  // MARK: Rejected keys

  func testMalformedKeysAreInvalid() throws {
    let invalid: [CBORItem] = [
      [],  // not a map
      [:],  // no kty
      [-1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // no kty
      [1: .bytes(Data([2])), -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // kty type
      [1: 2, -2: .bytes(x32), -3: .bytes(y32)],  // no crv
      [1: 2, -1: .bytes(Data([1])), -2: .bytes(x32), -3: .bytes(y32)],  // crv type
      [1: 2, -1: 6, -2: .bytes(x32), -3: .bytes(y32)],  // Ed25519 is not an EC2 curve
      [1: 1, -1: 1, -2: .bytes(x32)],  // P-256 is not an OKP curve
      [1: 2, -1: 1, -2: .bytes(x32)],  // x without y
      [1: 2, -1: 1, -3: .bytes(y32)],  // y without x
      [1: 2, -1: 1],  // neither public nor private
      [1: 1, -1: 6],
      [1: 2, -1: 1, -2: .bytes(x32.dropLast()), -3: .bytes(y32)],  // short x
      [1: 2, -1: 1, -2: .bytes(x32), -3: .bytes(y32 + [0])],  // long y
      [1: 2, -1: 2, -2: .bytes(x32), -3: .bytes(y32)],  // P-384 with 32-byte coordinates
      [1: 2, -1: 3, -2: .bytes(Data(count: 65)), -3: .bytes(Data(count: 65))],  // P-521 is 66
      [1: 2, -1: 1, -2: .bytes(x32), -3: .bytes(y32), -4: .bytes(Data(count: 31))],  // short d
      [1: 1, -1: 6, -2: .bytes(Data(count: 31))],  // short Ed25519 key
      [1: 1, -1: 6, -2: "x"],  // x type
      [1: 2, -1: 1, -2: .bytes(x32), -3: 0],  // y type
      [1: 2, -1: 1, -2: .bytes(x32), -3: .bytes(y32), -4: true],  // d type
      [1: 2, 2: "kid", -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // kid type
      [1: 2, 3: .bytes(Data()), -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // alg type
      [1: 2, 4: [], -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // empty key_ops
      [1: 2, 4: 2, -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // key_ops type
      [1: 2, 4: [.bytes(Data())], -1: 1, -2: .bytes(x32), -3: .bytes(y32)],
      [1: 2, 5: 0, -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // Base IV type
      [1: 2, .bytes(Data()): 0, -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // key that is no label
    ]
    for item in invalid {
      assertCOSEError(.invalidKey, try COSEKey(item))
    }

    // A repeated label, under limits that let the CBOR decoder pass it.
    let repeated = CBORItem.map([
      .init(key: 1, value: 1), .init(key: -1, value: 6),
      .init(key: -2, value: .bytes(x32)), .init(key: -2, value: .bytes(y32)),
    ])
    assertCOSEError(.invalidKey, try COSEKey(decoding: try repeated.encoded(), limits: .init()))
    XCTAssertThrowsError(try COSEKey(decoding: try repeated.encoded())) { error in
      XCTAssertEqual((error as? CBORLDError)?.code, .notCBOR)
    }

    assertCOSEError(.invalidKey, try COSEKey(curve: .ed25519, x: x32, y: y32))
    assertCOSEError(.invalidKey, try COSEKey(curve: .p256, x: x32))
  }

  func testOtherKeyKindsAreUnsupported() throws {
    let unsupported: [CBORItem] = [
      [1: 4, -1: .bytes(Data(count: 32))],  // Symmetric
      [1: 3, -1: .bytes(Data(count: 256)), -2: .bytes(Data([1, 0, 1]))],  // RSA
      [1: "EC2", -1: 1, -2: .bytes(x32), -3: .bytes(y32)],  // text kty
      [1: 0, -1: 1],  // reserved
      [1: 1, -1: 4, -2: .bytes(x32)],  // X25519, key agreement
      [1: 1, -1: 5, -2: .bytes(Data(count: 56))],  // X448
      [1: 1, -1: 7, -2: .bytes(Data(count: 57))],  // Ed448
      [1: 2, -1: 8, -2: .bytes(x32), -3: .bytes(y32)],  // secp256k1
      [1: 2, -1: "P-256", -2: .bytes(x32), -3: .bytes(y32)],  // text crv
      [1: 2, -1: 1, -2: .bytes(x32), -3: true],  // compressed point
      [1: 2, -1: 1, -2: .bytes(x32), -3: false],
    ]
    for item in unsupported {
      assertCOSEError(.unsupportedKey, try COSEKey(item))
    }
  }

  func testKeySetShape() throws {
    assertCOSEError(.invalidKeySet, try COSEKeySet([]))
    assertCOSEError(.invalidKeySet, try COSEKeySet([:]))
    assertCOSEError(.invalidKeySet, try COSEKeySet(decoding: hex("a0")))
    // A lone key is not a key set.
    assertCOSEError(.invalidKeySet, try COSEKeySet(decoding: Vectors.rfc8392A23Key))

    // Malformed elements are skipped with their reason.
    let set = try COSEKeySet([
      [1: 1, -1: 6, -2: .bytes(x32)],
      "not a key",
      [1: 2, -1: 1, -2: .bytes(x32)],
      [1: 4, -1: .bytes(Data(count: 16))],
    ])
    XCTAssertEqual(set.keys.count, 1)
    XCTAssertEqual(set.skipped.map(\.index), [1, 2, 3])
    XCTAssertEqual(set.skipped.map(\.error.code), [.invalidKey, .invalidKey, .unsupportedKey])
  }

  // MARK: Usage policy

  func testAlgorithmAndCurvePolicy() throws {
    let pairs: [(COSEKey.Curve, COSEAlgorithm)] = [
      (.p256, .es256), (.p384, .es384), (.p521, .es512), (.ed25519, .edDSA),
    ]
    for (curve, paired) in pairs {
      let coordinate = Data(repeating: 1, count: curve.fieldLength)
      let key = try COSEKey(
        curve: curve, x: coordinate, y: curve.keyType == .ec2 ? coordinate : nil)
      for (_, algorithm) in pairs {
        let issue = key.usageIssue(for: algorithm, operation: .verify)
        if algorithm == paired {
          XCTAssertNil(issue, "\(curve) with \(algorithm)")
        } else if case .keyAlgorithmMismatch = issue {
          continue
        } else {
          XCTFail("\(curve) with \(algorithm): \(String(describing: issue))")
        }
      }
      XCTAssertEqual(
        key.usageIssue(for: .other(-257), operation: .verify),
        .unsupportedAlgorithm(.other(-257)))
    }
  }

  func testKeyAlgAndKeyOpsPolicy() throws {
    let restricted = try COSEKey(curve: .p256, x: x32, y: y32, algorithm: .es384)
    guard case .keyAlgorithmMismatch = restricted.usageIssue(for: .es256, operation: .verify)
    else { return XCTFail("Expected a key and algorithm mismatch") }

    let verifyOnly = try COSEKey(curve: .p256, x: x32, y: y32, keyOperations: [.verify])
    XCTAssertNil(verifyOnly.usageIssue(for: .es256, operation: .verify))
    XCTAssertEqual(
      verifyOnly.usageIssue(for: .es256, operation: .sign), .keyOperationNotPermitted(.sign))

    let encryptOnly = try COSEKey(
      curve: .p256, x: x32, y: y32, keyOperations: [COSEKeyOperation(3), COSEKeyOperation(7)])
    XCTAssertEqual(
      encryptOnly.usageIssue(for: .es256, operation: .verify), .keyOperationNotPermitted(.verify))
  }

  func testAlgorithmValues() {
    XCTAssertEqual(COSEAlgorithm(-7), .es256)
    XCTAssertEqual(COSEAlgorithm(-35), .es384)
    XCTAssertEqual(COSEAlgorithm(-36), .es512)
    XCTAssertEqual(COSEAlgorithm(-8), .edDSA)
    XCTAssertEqual(COSEAlgorithm.es256.label, -7)
    XCTAssertEqual(COSEAlgorithm.es384.label, -35)
    XCTAssertEqual(COSEAlgorithm.es512.label, -36)
    XCTAssertEqual(COSEAlgorithm.edDSA.label, -8)
    XCTAssertEqual(COSEAlgorithm.other(-7), .es256)
    XCTAssertEqual(COSEAlgorithm.other(-7).name, "ES256")
    XCTAssertFalse(COSEAlgorithm(-257).isImplemented)
    XCTAssertTrue(COSEAlgorithm.other(-8).isImplemented)
  }
}
