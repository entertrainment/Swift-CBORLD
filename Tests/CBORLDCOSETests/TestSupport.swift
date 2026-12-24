import CBORLD
import CBORLDCOSE
import Foundation
import XCTest

/// Decodes a hex string written in the test source.
func hex(_ string: String, file: StaticString = #filePath, line: UInt = #line) -> Data {
  let digits = Array(string.utf8)
  guard digits.count % 2 == 0 else {
    XCTFail("Odd number of hex digits", file: file, line: line)
    return Data()
  }
  var data = Data(capacity: digits.count / 2)
  for index in stride(from: 0, to: digits.count, by: 2) {
    guard let byte = UInt8(String(decoding: digits[index..<(index + 2)], as: UTF8.self), radix: 16)
    else {
      XCTFail("Invalid hex digits", file: file, line: line)
      return Data()
    }
    data.append(byte)
  }
  return data
}

func hexString(_ data: Data) -> String {
  data.map { String(format: "%02x", $0) }.joined()
}

/// Asserts that `expression` throws a ``COSEError`` with `code`.
func assertCOSEError<T>(
  _ code: COSEError.Code,
  _ expression: @autoclosure () throws -> T,
  file: StaticString = #filePath,
  line: UInt = #line
) {
  XCTAssertThrowsError(try expression(), file: file, line: line) { error in
    guard let error = error as? COSEError else {
      XCTFail("Expected a COSEError, got \(error)", file: file, line: line)
      return
    }
    XCTAssertEqual(error.code, code, error.message, file: file, line: line)
  }
}

/// Published test vectors, copied from the RFC text and from the COSE
/// working group's example repository.
enum Vectors {
  /// "This is the content.", the payload of the RFC 9052 Appendix C
  /// examples.
  static let content = Data("This is the content.".utf8)

  // MARK: RFC 9052 Appendix C.2.1, Single ECDSA Signature

  /// The signature of RFC 9052 Appendix C.2.1.
  static let rfc9052C21Signature = hex(
    "8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e"
      + "2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36")

  /// The message of RFC 9052 Appendix C.2.1, built from its diagnostic
  /// notation:
  ///
  ///     18([ h'a10126', {4: '11'}, 'This is the content.', h'8eb3...cb36' ])
  static let rfc9052C21Message: CBORItem = .tagged(
    18,
    [
      .bytes(hex("a10126")),
      [4: .bytes(Data("11".utf8))],
      .bytes(content),
      .bytes(rfc9052C21Signature),
    ])

  // MARK: RFC 9052 Appendix C.7, COSE Keys

  /// One EC2 key of RFC 9052 Appendix C.7.
  struct RFC9052Key {
    let kid: String
    let crv: Int64
    let x: String
    let y: String
    let d: String
  }

  static let meriadoc = RFC9052Key(
    kid: "meriadoc.brandybuck@buckland.example",
    crv: 1,
    x: "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d",
    y: "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c",
    d: "aff907c99f9ad3aae6c4cdf21122bce2bd68b5283e6907154ad911840fa208cf")

  /// The key with a kid of "11", which signs the Appendix C.2.1 example.
  static let eleven = RFC9052Key(
    kid: "11",
    crv: 1,
    x: "bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff",
    y: "20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
    d: "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3")

  static let bilbo = RFC9052Key(
    kid: "bilbo.baggins@hobbiton.example",
    crv: 3,
    x: "0072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671"
      + "eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad",
    y: "01dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55"
      + "e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475",
    d: "00085138ddabf5ca975f5860f91a08e91d6d5f9a76ad4018766a476680b55cd339"
      + "e8ab6c72b5facdb2a2a50ac25bd086647dd3e2e6e99e84ca2c3609fdf177feb26d")

  static let peregrin = RFC9052Key(
    kid: "peregrin.took@tuckborough.example",
    crv: 1,
    x: "98f50a4ff6c05861c8860d13a638ea56c3f5ad7590bbfbf054e1c7b4d91d6280",
    y: "f01400b089867804b8e9fc96c3932161f1934f4223069170d924b7e03bf822bb",
    d: "02d1f7e6f26c43d4868d87ceb2353161740aacf1f7163647984b522a848df1c3")

  private static func publicKeyItem(_ key: RFC9052Key) -> CBORItem {
    [
      -1: CBORItem(key.crv),
      -2: .bytes(hex(key.x)),
      -3: .bytes(hex(key.y)),
      1: 2,
      2: .bytes(Data(key.kid.utf8)),
    ]
  }

  private static func privateKeyItem(_ key: RFC9052Key) -> CBORItem {
    [
      1: 2,
      2: .bytes(Data(key.kid.utf8)),
      -1: CBORItem(key.crv),
      -2: .bytes(hex(key.x)),
      -3: .bytes(hex(key.y)),
      -4: .bytes(hex(key.d)),
    ]
  }

  private static func symmetricKeyItem(kid: String, k: String) -> CBORItem {
    [1: 4, 2: .bytes(Data(kid.utf8)), -1: .bytes(hex(k))]
  }

  /// The COSE Key Set of RFC 9052 Appendix C.7.1 (public keys), from its
  /// diagnostic notation. The RFC gives its size as 481 bytes.
  static let rfc9052C71KeySet: CBORItem = [
    publicKeyItem(meriadoc),
    publicKeyItem(eleven),
    publicKeyItem(bilbo),
    publicKeyItem(peregrin),
  ]

  /// The COSE Key Set of RFC 9052 Appendix C.7.2 (private keys), from its
  /// diagnostic notation, shared-secret keys included. The RFC gives its
  /// size as 816 bytes.
  static let rfc9052C72KeySet: CBORItem = [
    privateKeyItem(meriadoc),
    privateKeyItem(eleven),
    privateKeyItem(bilbo),
    symmetricKeyItem(
      kid: "our-secret",
      k: "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"),
    privateKeyItem(peregrin),
    symmetricKeyItem(kid: "our-secret2", k: "849b5786457c1491be3a76dcea6c4271"),
    symmetricKeyItem(
      kid: "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
      k: "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"),
  ]

  // MARK: RFC 8392 Appendix A

  /// RFC 8392 Appendix A.1, Figure 2: Example CWT Claims Set.
  static let rfc8392A1Claims = hex(
    "a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572696b7703"
      + "7818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0"
      + "051a5610d9f0061a5610d9f007420b71")

  /// RFC 8392 Appendix A.2.3, Figure 8: ECDSA 256-Bit COSE Key.
  static let rfc8392A23Key = hex(
    "a72358206c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858"
      + "bc206c1922582060f7f1a780d8a783bfb7a2dd6b2796e8128dbbcef9d3d168db"
      + "9529971a36e7b9215820143329cce7868e416927599cf65a34f3ce2ffda55a7e"
      + "ca69ed8919a394d42f0f2001010202524173796d6d6574726963454344534132"
      + "35360326")

  /// RFC 8392 Appendix A.3, Figure 10: Signed CWT.
  static let rfc8392A3SignedCWT = hex(
    "d28443a10126a104524173796d6d657472696345434453413235365850a701756"
      + "36f61703a2f2f61732e6578616d706c652e636f6d02656572696b77037818636f"
      + "61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a5610d"
      + "9f0061a5610d9f007420b7158405427c1ff28d23fbad1f29c4c7c6a555e601d6f"
      + "a29f9179bc3d7438bacaca5acd08c8d4d4f96131680c429a01f85951ecee743a5"
      + "2b9b63632c57209120e1c9e30")

  /// RFC 8392 Appendix A.4, Figure 12: MACed CWT with the CWT tag,
  /// `61(17([...]))`.
  static let rfc8392A4MACedCWT = hex(
    "d83dd18443a10104a1044c53796d6d65747269633235365850a70175636f6170"
      + "3a2f2f61732e6578616d706c652e636f6d02656572696b77037818636f61703a"
      + "2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a5610d9f006"
      + "1a5610d9f007420b7148093101ef6d789200")

  /// The payload of RFC 8392 Appendix A.7, Figure 19: `{6: 1443944944.5}`.
  static let rfc8392A7Claims = hex("a106fb41d584367c200000")

  // MARK: COSE working group examples

  // From https://github.com/cose-wg/Examples, the repository RFC 9052
  // Appendix C refers to. Each `cbor` is the file's `output.cbor` and each
  // `toBeSigned` its `intermediates.ToBeSign_hex`.

  struct Example {
    let cbor: Data
    let toBeSigned: Data
  }

  /// sign1-tests/sign-pass-01.json, "Redo protected": the protected bucket
  /// is an encoded empty map and `alg` is unprotected.
  static let signPass01 = Example(
    cbor: hex(
      "d28441a0a201260442313154546869732069732074686520636f6e74656e742e"
        + "584087db0d2e5571843b78ac33ecb2830df7b6e0a4d5b7376de336b23c591c90"
        + "c425317e56127fbe04370097ce347087b233bf722b64072beb4486bda4031d27"
        + "244f"),
    toBeSigned: hex("846a5369676e617475726531404054546869732069732074686520636f6e74656e742e"))

  /// sign1-tests/sign-pass-02.json, "External": external data
  /// `11aa22bb33cc44dd55006699`.
  static let signPass02 = Example(
    cbor: hex(
      "d28443a10126a10442313154546869732069732074686520636f6e74656e742e"
        + "584010729cd711cb3813d8d8e944a8da7111e7b258c9bdca6135f7ae1adbee95"
        + "09891267837e1e33bd36c150326ae62755c6bd8e540c3e8f92d7d225e8db72b8"
        + "820b"),
    toBeSigned: hex(
      "846a5369676e61747572653143a101264c11aa22bb33cc44dd55006699"
        + "54546869732069732074686520636f6e74656e742e"))
  static let signPass02External = hex("11aa22bb33cc44dd55006699")

  /// sign1-tests/sign-pass-03.json, "Remove CBOR Tag": RFC 9052 Appendix
  /// C.2.1 without its tag.
  static let signPass03 = Example(
    cbor: hex(
      "8443a10126a10442313154546869732069732074686520636f6e74656e742e58"
        + "408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b011"
        + "7e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb"
        + "36"),
    toBeSigned: hex(
      "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e"))

  /// sign1-tests/sign-fail-01.json, "Wrong CBOR Tag": tag 998.
  static let signFail01 = hex(
    "d903e68443a10126a10442313154546869732069732074686520636f6e74656e"
      + "742e58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91ae"
      + "f0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c3"
      + "45cacb36")

  /// sign1-tests/sign-fail-02.json, "Change signature": the last payload
  /// byte is altered.
  static let signFail02 = hex(
    "d28443a10126a10442313154546869732069732074686520636f6e74656e742f"
      + "58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0"
      + "117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345ca"
      + "cb36")

  /// ecdsa-examples/ecdsa-sig-01.json, "ECDSA-01: ECDSA - P-256 - sign0",
  /// signed by the key "11" with a protected content type.
  static let ecdsaSig01 = Example(
    cbor: hex(
      "d28445a201260300a10442313154546869732069732074686520636f6e74656e"
        + "742e58406520bbaf2081d7e0ed0f95f76eb0733d667005f7467cec4b87b9381a"
        + "6ba1ede8e00df29f32a37230f39a842a54821fdd223092819d7728efb9d3a008"
        + "0b75380b"),
    toBeSigned: hex(
      "846a5369676e61747572653145a2012603004054546869732069732074686520636f6e74656e742e"))

  /// ecdsa-examples/ecdsa-sig-02.json, "ECDSA - P-384 - sign1".
  static let ecdsaSig02 = Example(
    cbor: hex(
      "d28444a1013822a104445033383454546869732069732074686520636f6e7465"
        + "6e742e58605f150abd1c7d25b32065a14e05d6cb1f665d10769ff455ea9a2e0a"
        + "dab5de63838db257f0949c41e13330e110eba7b912f34e1546fb1366a2568faa"
        + "91ec3e6c8d42f4a67a0edf731d88c9aead52258b2e2c4740ef614f02e9d91e9b"
        + "7b59622a3c"),
    toBeSigned: hex(
      "846a5369676e61747572653144a10138224054546869732069732074686520636f6e74656e742e"))
  /// The P-384 key of ecdsa-sig-02.json (kid "P384"), converted from the
  /// file's base64url.
  static let p384X = hex(
    "9132723f6292b010619dbe248d698c17b58756c639e7150f81bee4eb8ac37236"
      + "ad0a1a19d67be32a66263e1e524d129c")
  static let p384Y = hex(
    "98cd3078c554d832ac603c4326410ff61662459b41f1f3df5dbcc83598ff7c5e"
      + "d8411ca735679d1c4cb3009397d9ef2c")

  /// ecdsa-examples/ecdsa-sig-03.json, "ECDSA-03: ECDSA - P-512 - sign0",
  /// signed by the P-521 key "bilbo.baggins@hobbiton.example".
  static let ecdsaSig03 = Example(
    cbor: hex(
      "d28444a1013823a104581e62696c626f2e62616767696e7340686f626269746f"
        + "6e2e6578616d706c6554546869732069732074686520636f6e74656e742e5884"
        + "01664dd6962091b5100d6e1833d503539330ec2bc8fd3e8996950ce9f70259d9"
        + "a30f73794f603b0d3e7c5e9c4c2a57e10211f76e79df8ffd1b79d7ef5b9fa7da"
        + "109001965fa2d37e093bb13c040399c467b3b9908c09db2b0f1f4996fe07bb02"
        + "aaa121a8e1c671f3f997ade7d651081017057bd3a8a5fbf394972ea71cfdc15e"
        + "6f8fe2e1"),
    toBeSigned: hex(
      "846a5369676e61747572653144a10138234054546869732069732074686520636f6e74656e742e"))

  /// ecdsa-examples/ecdsa-sig-04.json, "ECDSA - P-256 w/ SHA-512 -
  /// implicit": ES512 signed with the P-256 key "11".
  static let ecdsaSig04 = Example(
    cbor: hex(
      "d28444a1013823a10442313154546869732069732074686520636f6e74656e74"
        + "2e5840eb18b84ed674284e5ed861c3943e101bed5db9f560c0f0292b34362990"
        + "d1c59b10df7946cbc6ca3dcbd6c17a6dd1d711f50337baa6b4fcfae0efc70e52"
        + "c1de0f"),
    toBeSigned: hex(
      "846a5369676e61747572653144a10138234054546869732069732074686520636f6e74656e742e"))

  /// eddsa-examples/eddsa-sig-01.json, "EdDSA-01: EdDSA - 25519 - sign0".
  static let eddsaSig01 = Example(
    cbor: hex(
      "d28445a201270300a10442313154546869732069732074686520636f6e74656e"
        + "742e58407142fd2ff96d56db85bee905a76ba1d0b7321a95c8c4d3607c578193"
        + "2b7afb8711497dfa751bf40b58b3bcc32300b1487f3db34085eef013bf08f4a4"
        + "4d6fef0d"),
    toBeSigned: hex(
      "846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e"))
  /// The Ed25519 key of eddsa-sig-01.json (`x_hex` and `d_hex`).
  static let ed25519X = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
  static let ed25519D = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")

  /// eddsa-examples/eddsa-sig-02.json, "EdDSA - 448 - sign1".
  static let eddsaSig02 = hex(
    "d28443a10127a10445656434343854546869732069732074686520636f6e7465"
      + "6e742e5872988240a3a2f189bd486de14aa77f54686c576a09f2e7ed9bae910d"
      + "f9139c2ac3be7c27b7e10a20fa17c9d57d3510a2cf1f634bc0345ab9be008498"
      + "42171d1e9e98b2674c0e38bfcf6c557a1692b01b71015a47ac9f7748840cad1d"
      + "a80cbb5b349309febb912672b377c8b2072af1598b3700")
  /// The Ed448 public key of eddsa-sig-02.json (`x_hex`).
  static let ed448X = hex(
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
      + "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180")
}
