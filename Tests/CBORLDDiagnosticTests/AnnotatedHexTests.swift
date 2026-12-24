import CBORLD
import Foundation
import XCTest

@testable import CBORLDDiagnostic

final class AnnotatedHexTests: XCTestCase {
  private func dump(
    _ hexValue: String, _ options: CBORDiagnostic.HexOptions = .init()
  ) throws -> String {
    try CBORDiagnostic.annotatedHex(hex(hexValue), options: options)
  }

  func testMapWithNestedArray() throws {
    XCTAssertEqual(
      try dump("a26161016162820203"),
      """
      a2             # map(2)
         61          # text(1)
            61       # "a"
         01          # unsigned(1)
         61          # text(1)
            62       # "b"
         82          # array(2)
            02       # unsigned(2)
            03       # unsigned(3)
      """)
  }

  func testIndefiniteLengthArrays() throws {
    XCTAssertEqual(
      try dump("9f018202039f0405ffff"),
      """
      9f             # array(*)
         01          # unsigned(1)
         82          # array(2)
            02       # unsigned(2)
            03       # unsigned(3)
         9f          # array(*)
            04       # unsigned(4)
            05       # unsigned(5)
            ff       # break
         ff          # break
      """)
  }

  func testWideHeadsMoveTheCommentColumn() throws {
    XCTAssertEqual(
      try dump("c1fb41d452d9ec200000"),
      """
      c1                      # tag(1)
         fb 41d452d9ec200000  # float64(1363896240.5)
      """)
    // 24, 1000, -100, -1, false, 24(h'6449455446'), 1.5, -Infinity, simple(255)
    XCTAssertEqual(
      try dump("8918181903e8386320f4d818456449455446f93e00faff800000f8ff"),
      """
      89                   # array(9)
         18 18             # unsigned(24)
         19 03e8           # unsigned(1000)
         38 63             # negative(99)
         20                # negative(0)
         f4                # false
         d8 18             # tag(24)
            45             # bytes(5)
               6449455446  # 'dIETF'
         f9 3e00           # float16(1.5)
         fa ff800000       # float32(-Infinity)
         f8 ff             # simple(255)
      """)
  }

  func testOffsetsAndStringChunks() throws {
    let offsets = CBORDiagnostic.HexOptions(showsOffsets: true)
    XCTAssertEqual(
      try dump("5f42010243030405ff", offsets),
      """
      0000  5f             # bytes(*)
      0001     42          # bytes(2)
      0002        0102     # h'0102'
      0004     43          # bytes(3)
      0005        030405   # h'030405'
      0008     ff          # break
      """)
    XCTAssertEqual(
      try dump("bf6346756ef563416d7421ff", offsets),
      """
      0000  bf             # map(*)
      0001     63          # text(3)
      0002        46756e   # "Fun"
      0005     f5          # true
      0006     63          # text(3)
      0007        416d74   # "Amt"
      000a     21          # negative(1)
      000b     ff          # break
      """)
  }

  func testSequencesTextAndOptions() throws {
    let sequence = CBORDiagnostic.HexOptions(sequence: true)
    XCTAssertEqual(
      try dump("0163e6b0b4f7f0f6", sequence),
      """
      01             # unsigned(1)
      63             # text(3)
         e6b0b4      # "\u{6c34}"
      f7             # undefined
      f0             # simple(16)
      f6             # null
      """)
    XCTAssertEqual(try dump("", sequence), "")
    XCTAssertThrowsError(try dump("0101"))
    XCTAssertEqual(
      try dump("8163e6b0b4", .init(indent: 1, escapesNonASCII: true)),
      """
      81             # array(1)
       63            # text(3)
        e6b0b4       # "\\u6c34"
      """)
    // Empty strings have no content line; quotes and backslashes in byte
    // strings fall back to hex.
    XCTAssertEqual(
      try dump("844060422762415c"),
      """
      84             # array(4)
         40          # bytes(0)
         60          # text(0)
         42          # bytes(2)
            2762     # h'2762'
         41          # bytes(1)
            5c       # h'5c'
      """)
  }

  func testLongContentDoesNotPushTheCommentColumnOut() throws {
    let content = String(repeating: "ab", count: 40)
    XCTAssertEqual(
      try dump("82" + "5828" + content + "01"),
      """
      82             # array(2)
         58 28       # bytes(40)
            \(content)  # h'\(content)'
         01          # unsigned(1)
      """)
  }

  func testOffsetsWidenForLargeInput() throws {
    let bytes =
      Data([0x5a, 0x00, 0x01, 0x00, 0x00]) + Data(repeating: 0x41, count: 0x10000) + Data([0x01])
    let dump = try CBORDiagnostic.annotatedHex(
      bytes, options: .init(showsOffsets: true, sequence: true))
    let lines = dump.split(separator: "\n")
    XCTAssertEqual(lines.count, 3)
    XCTAssertEqual(lines.first, "00000  5a 00010000    # bytes(65536)")
    XCTAssertTrue(lines[1].hasPrefix("00005     4141"))
    XCTAssertEqual(lines.last, "10005  01             # unsigned(1)")
  }

  /// Every byte appears once and in order, whatever the input.
  func testDumpIsLossless() throws {
    for row in appendixA {
      let dump = try CBORDiagnostic.annotatedHex(hex(row.hex))
      XCTAssertEqual(AnnotatedHexTests.bytes(ofDump: dump), row.hex, row.hex)
    }
  }

  /// The hex digits to the left of each line's comment.
  static func bytes(ofDump dump: String) -> String {
    dump.split(separator: "\n").map { line in
      line.prefix { $0 != "#" }.filter { $0 != " " }
    }.joined()
  }
}
