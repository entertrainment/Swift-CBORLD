import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// Every CDDL example in the body and appendices of RFC 8610, transcribed
/// from https://www.rfc-editor.org/rfc/rfc8610.txt. Each must parse; where
/// the RFC gives instances, they are validated too.
///
/// Fragments the RFC shows without the rules they depend on are joined with
/// those rules, which the comment on each entry says.
final class CDDLRFC8610ExampleTests: XCTestCase {
  private static let examples: [(citation: String, source: String)] = [
    (
      "Section 2.1, Figure 1: Using a Group Directly in a Map",
      """
      person = {
        age: int,
        name: tstr,
        employer: tstr,
      }
      """
    ),
    (
      "Section 2.1, Figure 2: A Basic Group",
      """
      pii = (
        age: int,
        name: tstr,
        employer: tstr,
      )
      """
    ),
    (
      "Section 2.1, Figure 3: Using a Group by Name (with Figure 2's pii)",
      """
      person = {
        pii
      }
      pii = (
        age: int,
        name: tstr,
        employer: tstr,
      )
      """
    ),
    (
      "Section 2.1, Figure 4: Using a Parenthesized Group in a Map",
      """
      person = {(
        age: int,
        name: tstr,
        employer: tstr,
      )}
      """
    ),
    (
      "Section 2.1, Figure 5: Maps with Copy/Paste",
      """
      person = {
        age: int,
        name: tstr,
        employer: tstr,
      }

      dog = {
        age: int,
        name: tstr,
        leash-length: float,
      }
      """
    ),
    (
      "Section 2.1, Figure 6: Using a Group for Factorization",
      """
      person = {
        identity,
        employer: tstr,
      }

      dog = {
        identity,
        leash-length: float,
      }

      identity = (
        age: int,
        name: tstr,
      )
      """
    ),
    (
      "Section 2.2.2: choices of values",
      """
      attire = "bow tie" / "necktie" / "Internet attire"
      protocol = 6 / 17
      """
    ),
    (
      "Section 2.2.2: group choice",
      """
      address = { delivery }

      delivery = (
      street: tstr, ? number: uint, city //
      po-box: uint, city //
      per-pickup: true )

      city = (
      name: tstr, zip-code: uint
      )
      """
    ),
    (
      "Section 2.2.2: additional alternatives with /= and //=",
      """
      attire /= "swimwear"

      delivery //= (
      lat: float, long: float, drone-type: tstr
      )
      """
    ),
    (
      "Section 2.2.2.1: ranges",
      """
      device-address = byte
      max-byte = 255
      byte = 0..max-byte ; inclusive range
      first-non-byte = 256
      byte1 = 0...first-non-byte ; byte1 is equivalent to byte
      """
    ),
    (
      "Section 2.2.2.1: integer and float ranges, including the undefined ones",
      """
      int-range = 0..10 ; only integers match
      float-range = 0.0..10.0 ; only floats match
      BAD-range1 = 0..10.0 ; NOT DEFINED
      BAD-range2 = 0.0..10 ; NOT DEFINED
      numeric-range = int-range / float-range
      """
    ),
    (
      "Section 2.2.2.2: Turning a Group into a Choice",
      """
      terminal-color = &basecolors
      basecolors = (
        black: 0,  red: 1,  green: 2,  yellow: 3,
        blue: 4,  magenta: 5,  cyan: 6,  white: 7,
      )
      extended-color = &(
        basecolors,
        orange: 8,  pink: 9,  purple: 10,  brown: 11,
      )
      """
    ),
    (
      "Section 2.2.3: Representation Types",
      """
      my_breakfast = #6.55799(breakfast)   ; cbor-any is too general!
      breakfast = cereal / porridge
      cereal = #6.998(tstr)
      porridge = #6.999([liquid, solid])
      liquid = milk / water
      milk = 0
      water = 1
      solid = tstr
      """
    ),
    (
      "Section 3.1: General Conventions",
      """
      ; This is a comment
      person = { g }

      g = (
        "name": tstr,
        age: int,  ; "age" is a bareword
      )
      """
    ),
    (
      "Section 3.2: Occurrence",
      """
      apartment = {
        kitchen: size,
        * bedroom: size,
      }
      size = float ; in m2
      """
    ),
    (
      "Section 3.2: the entry the third line turns into, placed in the same map",
      """
      apartment = {
        kitchen: size,
        ? bedroom: size,
      }
      size = float ; in m2
      """
    ),
    (
      "Section 3.4: Arrays",
      """
      unlimited-people = [* person]
      one-or-two-people = [1*2 person]
      at-least-two-people = [2* person]
      person = (
          name: tstr,
          age: uint,
      )
      """
    ),
    (
      "Section 3.5.1: a record with a structure embedded",
      """
      Geography = [
        city           : tstr,
        gpsCoordinates : GpsCoordinates,
      ]

      GpsCoordinates = {
        longitude      : uint,            ; degrees, scaled by 10^7
        latitude       : uint,            ; degrees, scaled by 10^7
      }
      """
    ),
    (
      "Section 3.5.1: located-samples with bareword keys",
      """
      located-samples = {
        sample-point: int,
        samples: [+ float],
      }
      """
    ),
    (
      "Section 3.5.1: located-samples with double arrows",
      """
      located-samples = {
        "sample-point" => int,
        "samples" => [+ float],
      }
      """
    ),
    (
      "Section 3.5.1: located-samples with a table entry",
      """
      located-samples = {
        sample-point: int,
        samples: [+ float],
        * equipment-type => equipment-tolerances,
      }
      equipment-type = [name: tstr, manufacturer: tstr]
      equipment-tolerances = [+ [float, float]]
      """
    ),
    (
      "Section 3.5.1: PersonalData with optional entries",
      """
      PersonalData = {
        ? displayName: tstr,
        NameComponents,
        ? age: uint,
      }

      NameComponents = (
        ? firstName: tstr,
        ? familyName: tstr,
      )
      """
    ),
    (
      "Section 3.5.1, Figure 7: Personal Data: Example for Extensibility",
      """
      PersonalData = {
        ? displayName: tstr,
        NameComponents,
        ? age: uint,
        * tstr => any
      }

      NameComponents = (
        ? firstName: tstr,
        ? familyName: tstr,
      )
      """
    ),
    (
      "Section 3.5.2: Tables",
      """
      square-roots = {* x => y}
      x = int
      y = float
      """
    ),
    (
      "Section 3.5.2: a conversion table",
      """
      tostring = {* mynumber => tstr}
      mynumber = int / float
      """
    ),
    (
      "Section 3.5.3: Non-deterministic Order",
      """
      labeled-values = {
        ? fritz: number,
        * label => value
      }
      label = text
      value = number
      """
    ),
    (
      "Section 3.5.3: do-not-do-this",
      """
      do-not-do-this = {
        int => int,
        int => 6,
      }
      """
    ),
    (
      "Section 3.5.4: the extensibility idiom without a cut",
      """
      extensible-map-example = {
        ? "optional-key" => int,
        * tstr => any
      }
      """
    ),
    (
      "Section 3.5.4: with a cut",
      """
      extensible-map-example = {
        ? "optional-key" ^ => int,
        * tstr => any
      }
      """
    ),
    (
      "Section 3.5.4: the colon shortcut",
      """
      extensible-map-example = {
        ? "optional-key": int,
        * tstr => any
      }
      """
    ),
    (
      "Section 3.5.4: the colon shortcut with a bareword",
      """
      extensible-map-example = {
        ? optional-key: int,
        * tstr => any
      }
      """
    ),
    (
      "Section 3.6: a line from the prelude",
      """
      biguint = #6.2(bstr)
      """
    ),
    (
      "Section 3.6: a tag outside the prelude",
      """
      buuid = #6.37(bstr)
      """
    ),
    (
      "Section 3.6: an optional tag",
      """
      my_uri = #6.32(tstr) / tstr
      """
    ),
    (
      "Section 3.7: headers without unwrapping",
      """
      basic-header-group = (
        field1: int,
        field2: text,
      )

      basic-header = [ basic-header-group ]

      advanced-header = [
        basic-header-group,
        field3: bytes,
        field4: number, ; as in the tagged type "time"
      ]
      """
    ),
    (
      "Section 3.7: headers with unwrapping",
      """
      basic-header = [
        field1: int,
        field2: text,
      ]

      advanced-header = [
        ~basic-header,
        field3: bytes,
        field4: ~time,
      ]
      """
    ),
    (
      "Section 3.8.1, Figure 8: Control for Size in Bytes",
      """
      full-address = [[+ label], ip4, ip6]
      ip4 = bstr .size 4
      ip6 = bstr .size 16
      label = bstr .size (1..63)
      """
    ),
    (
      "Section 3.8.1, Figure 9: Control for Integer Size in Bytes",
      """
      audio_sample = uint .size 3 ; 24-bit, equivalent to 0...16777216
      """
    ),
    (
      "Section 3.8.2, Figure 10: Control for What Bits Can Be Set",
      """
      tcpflagbytes = bstr .bits flags
      flags = &(
        fin: 8,
        syn: 9,
        rst: 10,
        psh: 11,
        ack: 12,
        urg: 13,
        ece: 14,
        cwr: 15,
        ns: 0,
      ) / (4..7) ; data offset bits

      rwxbits = uint .bits rwx
      rwx = &(r: 2, w: 1, x: 0)
      """
    ),
    (
      "Section 3.8.3, Figure 11: Control with an XSD regexp",
      """
      nai = tstr .regexp "[A-Za-z0-9]+@[A-Za-z0-9]+(\\\\.[A-Za-z0-9]+)+"
      """
    ),
    (
      "Section 3.8.4: \"bytes .cbor type1\" and \"bytes .cborseq type2\", given rules to stand in",
      """
      embedded = bytes .cbor type1
      sequence = bytes .cborseq type2
      type1 = any
      type2 = [* any]
      """
    ),
    (
      "Section 3.8.5: \"type1 .and type2\" and \"type1 .within type2\", given rules to stand in",
      """
      both = type1 .and type2
      inside = type1 .within type2
      type1 = int
      type2 = 0..10
      """
    ),
    (
      "Section 3.8.5: .within with a socket",
      """
      message = $message .within message-structure
      message-structure = [message_type, *message_option]
      message_type = 0..255
      message_option = any

      $message /= [3, dough: text, topping: [* text]]
      $message /= [4, noodles: text, sauce: text, parmesan: bool]
      """
    ),
    (
      "Section 3.8.6: .ge",
      """
      speed = number .ge 0  ; unit: m/s
      """
    ),
    (
      "Section 3.8.6: .default",
      """
      timer = {
        time: uint,
        ? displayed-step: (number .gt 0) .default 1
      }
      """
    ),
    (
      "Section 3.9: Socket/Plug",
      """
      tcp-header = {seq: uint, ack: uint, * $$tcp-option}

      ; later, in a different file

      $$tcp-option //= (
      sack: [+(left: uint, right: uint)]
      )

      ; and, maybe in another file

      $$tcp-option //= (
      sack-permitted: true
      )
      """
    ),
    (
      "Section 3.9, Figure 12: Personal Data Example: Using Socket/Plug Extensibility",
      """
      PersonalData = {
        ? displayName: tstr,
        NameComponents,
        ? age: uint,
        * $$personaldata-extensions
      }

      NameComponents = (
        ? firstName: tstr,
        ? familyName: tstr,
      )

      ; The above already works as is.
      ; But then, we can add later:

      $$personaldata-extensions //= (
        favorite-salsa: tstr,
      )

      ; and again, somewhere else:

      $$personaldata-extensions //= (
        shoesize: uint,
      )
      """
    ),
    (
      "Section 3.10: Generics",
      """
      messages = message<"reboot", "now"> / message<"sleep", 1..100>
      message<t, v> = {type: t, value: v}
      """
    ),
    (
      "Section 3.11: group1",
      """
      t = [group1]
      group1 = (a / b // c / d)
      a = 1 b = 2 c = 3 d = 4
      """
    ),
    (
      "Section 3.11: group2",
      """
      t = {group2}
      group2 = (? ab: a / b // cd: c / d)
      a = 1 b = 2 c = 3 d = 4
      """
    ),
    (
      "Section 3.11: group3",
      """
      t = [group3]
      group3 = (+ a / b / c)
      a = 1 b = 2 c = 3
      """
    ),
    (
      "Section 3.11: group4",
      """
      t = [group4]
      group4 = (+ a // b / c)
      a = 1 b = 2 c = 3
      """
    ),
    (
      "Section 3.11: group4a",
      """
      t = [group4a]
      group4a = ((+ a) // (b / c))
      a = 1 b = 2 c = 3
      """
    ),
    (
      "Appendix D, Figure 14: CDDL Prelude",
      """
      any = #

      uint = #0
      nint = #1
      int = uint / nint

      bstr = #2
      bytes = bstr
      tstr = #3
      text = tstr

      tdate = #6.0(tstr)
      time = #6.1(number)
      number = int / float
      biguint = #6.2(bstr)
      bignint = #6.3(bstr)
      bigint = biguint / bignint
      integer = int / bigint
      unsigned = uint / biguint
      decfrac = #6.4([e10: int, m: integer])
      bigfloat = #6.5([e2: int, m: integer])
      eb64url = #6.21(any)
      eb64legacy = #6.22(any)
      eb16 = #6.23(any)
      encoded-cbor = #6.24(bstr)
      uri = #6.32(tstr)
      b64url = #6.33(tstr)
      b64legacy = #6.34(tstr)
      regexp = #6.35(tstr)
      mime-message = #6.36(tstr)
      cbor-any = #6.55799(any)

      float16 = #7.25
      float32 = #7.26
      float64 = #7.27
      float16-32 = float16 / float32
      float32-64 = float32 / float64
      float = float16-32 / float64

      false = #7.20
      true = #7.21
      bool = false / true
      nil = #7.22
      null = nil
      undefined = #7.23
      """
    ),
    (
      "Appendix E, Figure 15: JSON-Compatible Subset of CDDL Prelude",
      """
      any = #

      uint = #0
      nint = #1
      int = uint / nint

      tstr = #3
      text = tstr

      number = int / float

      float16 = #7.25
      float32 = #7.26
      float64 = #7.27
      float16-32 = float16 / float32
      float32-64 = float32 / float64
      float = float16-32 / float64

      false = #7.20
      true = #7.21
      bool = false / true
      nil = #7.22
      null = nil
      """
    ),
    (
      "Appendix E, Figure 16: I-JSON Types for CDDL (Not Part of Prelude)",
      """
      ij-uint = 0..9007199254740991
      ij-nint = -9007199254740991..-1
      ij-int = -9007199254740991..9007199254740991
      """
    ),
    (
      "Appendix E: additional types from the standard prelude",
      """
      biguint = #6.2(bstr)
      bignint = #6.3(bstr)
      bigint = biguint / bignint
      integer = int / bigint
      unsigned = uint / biguint
      """
    ),
    (
      "Appendix H: the reputon structure, verbose form",
      CDDLRFC8610ExampleTests.reputonVerbose
    ),
    (
      "Appendix H: the reputon structure, compact form",
      CDDLRFC8610ExampleTests.reputonCompact
    ),
  ]

  static let reputonVerbose = """
    reputation-object = {
      reputation-context,
      reputon-list
    }

    reputation-context = (
      application: text
    )

    reputon-list = (
      reputons: reputon-array
    )

    reputon-array = [* reputon]

    reputon = {
      rater-value,
      assertion-value,
      rated-value,
      rating-value,
      ? conf-value,
      ? normal-value,
      ? sample-value,
      ? gen-value,
      ? expire-value,
      * ext-value,
    }

    rater-value = ( rater: text )
    assertion-value = ( assertion: text )
    rated-value = ( rated: text )
    rating-value = ( rating: float16 )
    conf-value = ( confidence: float16 )
    normal-value = ( normal-rating: float16 )
    sample-value = ( sample-size: uint )
    gen-value = ( generated: uint )
    expire-value = ( expires: uint )
    ext-value = ( text => any )
    """

  static let reputonCompact = """
    reputation-object = {
      application: text
      reputons: [* reputon]
    }

    reputon = {
      rater: text
      assertion: text
      rated: text
      rating: float16
      ? confidence: float16
      ? normal-rating: float16
      ? sample-size: uint
      ? generated: uint
      ? expires: uint
      * text => any
    }
    """

  private func source(_ citationPrefix: String) -> String {
    Self.examples.first { $0.citation.hasPrefix(citationPrefix) }?.source ?? ""
  }

  func testEveryExampleParses() throws {
    XCTAssertEqual(Self.examples.count, 59)
    for example in Self.examples {
      do {
        let schema = try CDDLSchema(example.source)
        XCTAssertFalse(schema.ruleNames.isEmpty, example.citation)
      } catch {
        XCTFail("\(example.citation): \(error)")
      }
    }
  }

  /// Section 3.4 lists four valid values for `unlimited-people`.
  func testSection3_4ArrayInstances() {
    let cddl = source("Section 3.4")
    let instances: [CBORItem] = [
      ["roundlet", 1047, "psychurgy", 2204, "extrarhythmical", 2231],
      [],
      ["aluminize", 212, "climograph", 4124],
      [
        "penintime", 1513, "endocarditis", 4084, "impermeator", 1669,
        "coextension", 865,
      ],
    ]
    for instance in instances { assertValid(cddl, instance) }
    assertInvalid(cddl, ["roundlet", 1047, "psychurgy"])
    assertValid(cddl, ["a", 1], rule: "one-or-two-people")
    assertValid(cddl, ["a", 1, "b", 2], rule: "one-or-two-people")
    assertInvalid(cddl, [], rule: "one-or-two-people")
    assertInvalid(cddl, ["a", 1, "b", 2, "c", 3], rule: "one-or-two-people")
    assertInvalid(cddl, ["a", 1], rule: "at-least-two-people")
    assertValid(cddl, ["a", 1, "b", 2, "c", 3], rule: "at-least-two-people")
  }

  /// Section 3.5.1 gives one acceptable instance for Figure 7.
  func testFigure7Instance() {
    let cddl = source("Section 3.5.1, Figure 7")
    assertValid(
      cddl,
      [
        "familyName": "agust", "antiforeignism": "pretzel",
        "springbuck": "illuminatingly", "exuviae": "ephemeris",
        "kilometrage": "frogfish",
      ])
    // Without the wildcard the extra members are not allowed.
    assertInvalid(
      source("Section 3.5.1: PersonalData"),
      ["familyName": "agust", "antiforeignism": "pretzel"])
  }

  /// Section 3.5.4: `{ "optional-key": "nonsense" }` matches the idiom
  /// without a cut and none of the three with one.
  func testSection3_5_4CutInstances() {
    let instance: CBORItem = ["optional-key": "nonsense"]
    assertValid(source("Section 3.5.4: the extensibility idiom without a cut"), instance)
    assertInvalid(source("Section 3.5.4: with a cut"), instance)
    assertInvalid(source("Section 3.5.4: the colon shortcut"), instance)
    assertInvalid(source("Section 3.5.4: the colon shortcut with a bareword"), instance)
    for prefix in [
      "Section 3.5.4: the extensibility idiom without a cut", "Section 3.5.4: with a cut",
      "Section 3.5.4: the colon shortcut", "Section 3.5.4: the colon shortcut with a bareword",
    ] {
      assertValid(source(prefix), ["optional-key": 5, "other": "x"])
      assertValid(source(prefix), [:])
    }
  }

  /// Section 3.8.2 lists ten instances the CDDL tool generated for
  /// `tcpflagbytes`, and says all-clear strings of any length are valid.
  func testFigure10Instances() {
    let cddl = source("Section 3.8.2")
    for hex in [
      "906d", "01fc", "8145", "01b7", "013d", "409f", "018e", "c05f", "01fa", "01fe",
    ] {
      assertValid(cddl, hexBytes(hex))
    }
    assertValid(cddl, hexBytes(""))
    assertValid(cddl, hexBytes("00"))
    assertValid(cddl, hexBytes("000000"))
    // Bits 1...3 are in neither the enumeration nor 4..7.
    assertInvalid(cddl, hexBytes("02"))
    // Bit 16 (first bit of the third byte) is not allowed.
    assertInvalid(cddl, hexBytes("000001"))
    assertValid(cddl, 7, rule: "rwxbits")
    assertValid(cddl, 0, rule: "rwxbits")
    assertInvalid(cddl, 8, rule: "rwxbits")
  }

  /// Section 3.8.3 gives a string that matches Figure 11.
  func testFigure11Instance() {
    let cddl = source("Section 3.8.3")
    assertValid(cddl, "N1@CH57HF.4Znqe0.dYJRN.igjf")
    assertInvalid(cddl, "N1@CH57HF")
    assertInvalid(cddl, "no at sign")
  }

  /// Section 3.8.1: `uint .size 3` is `0...16777216`.
  func testFigure9Instances() {
    let cddl = source("Section 3.8.1, Figure 9")
    assertValid(cddl, 0)
    assertValid(cddl, 16_777_215)
    assertInvalid(cddl, 16_777_216)
  }

  /// Appendix H's instance, with ratings that half precision can hold. The
  /// RFC's own instance is JSON, whose ratings such as 0.34133473256800795
  /// are not half-precision values.
  func testAppendixHInstance() {
    let instance: CBORItem = [
      "application": "conchometry",
      "reputons": [
        [
          "rater": "Ephthianura", "assertion": "codding", "rated": "sphaerolitic",
          "rating": float16(0.5), "confidence": float16(0.25), "expires": 1568,
          "unplaster": "grassy",
        ],
        [
          "rater": "nonchargeable", "assertion": "raglan", "rated": "alienage",
          "rating": float16(0.75), "sample-size": 3514, "Aldebaran": "unchurched",
          "puruloid": "impersonable", "uninfracted": "pericarpoidal", "schorl": "Caro",
        ],
        [
          "rater": "precollectable", "assertion": "Merat", "rated": "thermonatrite",
          "rating": float16(0.125), "confidence": float16(0.5),
          "normal-rating": float16(1), "generated": 899, "speedy": "solidungular",
          "noviceship": "medicine", "checkrow": "epidictic",
        ],
      ],
    ]
    assertValid(Self.reputonVerbose, instance)
    assertValid(Self.reputonCompact, instance)

    let wide: CBORItem = [
      "application": "conchometry",
      "reputons": [
        [
          "rater": "a", "assertion": "b", "rated": "c",
          "rating": float64(0.34133473256800795),
        ]
      ],
    ]
    let errors = assertInvalid(Self.reputonCompact, wide)
    XCTAssertEqual(errors.first?.path, "/reputons/0/rating")
    assertInvalid(Self.reputonVerbose, wide)
    assertInvalid(Self.reputonCompact, ["application": "x"])
  }

  /// Section 2.2.2.1: `min..max` is one name; `min .. max` is a range.
  func testSection2_2_2_1NameVersusRange() {
    assertParseError("r = min..max", contains: "Undefined name 'min..max'")
    assertValid("r = min .. max\nmin = 1\nmax = 3", 2)
    assertInvalid("r = min .. max\nmin = 1\nmax = 3", 4)
    assertValid("r = min..max\nmin..max = 7", 7)
  }

  /// Section 2.2.2.1: the two BAD ranges are NOT DEFINED. They parse, and
  /// validating against them is an explicit error, never a match.
  func testSection2_2_2_1UndefinedRanges() {
    let cddl = source("Section 2.2.2.1: integer and float ranges")
    assertInvalid(cddl, 5, rule: "BAD-range1", kind: .schema)
    assertInvalid(cddl, 5.5, rule: "BAD-range2", kind: .schema)
    assertValid(cddl, 5, rule: "numeric-range")
    assertValid(cddl, 5.5, rule: "numeric-range")
    assertInvalid(cddl, 11, rule: "numeric-range")
    assertInvalid(cddl, 5.5, rule: "int-range")
    assertInvalid(cddl, 5, rule: "float-range")
  }
}
