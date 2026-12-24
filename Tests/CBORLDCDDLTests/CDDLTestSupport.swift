import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// A float item encoded in a chosen width, whatever its preferred width is.
func float16(_ value: Double) -> CBORItem {
  let bits = UInt64(Float16Bits.encode(value))
  return CBORFloat(bits: bits, width: .half).map(CBORItem.float) ?? .undefined
}

func float32(_ value: Float) -> CBORItem {
  CBORFloat(bits: UInt64(value.bitPattern), width: .single).map(CBORItem.float) ?? .undefined
}

func float64(_ value: Double) -> CBORItem {
  CBORFloat(bits: value.bitPattern, width: .double).map(CBORItem.float) ?? .undefined
}

/// Half-precision bits for the few exactly representable values tests use.
enum Float16Bits {
  static func encode(_ value: Double) -> UInt16 {
    let preferred = CBORFloat(value)
    precondition(preferred.width == .half, "\(value) is not exact in half precision")
    return UInt16(truncatingIfNeeded: preferred.bits)
  }
}

func bytes(_ values: UInt8...) -> CBORItem { .bytes(Data(values)) }

func hexBytes(_ string: String) -> CBORItem {
  var data = Data()
  var index = string.startIndex
  while index < string.endIndex {
    let next = string.index(index, offsetBy: 2)
    data.append(UInt8(string[index..<next], radix: 16) ?? 0)
    index = next
  }
  return .bytes(data)
}

func parse(_ source: String, file: StaticString = #filePath, line: UInt = #line) -> CDDLSchema? {
  do {
    return try CDDLSchema(source)
  } catch {
    XCTFail("CDDL failed to parse: \(error)\n\(source)", file: file, line: line)
    return nil
  }
}

/// Asserts that `item` validates against `rule` of `source` (the first rule
/// when `nil`).
func assertValid(
  _ source: String, _ item: CBORItem, rule: String? = nil,
  file: StaticString = #filePath, line: UInt = #line
) {
  guard let schema = parse(source, file: file, line: line) else { return }
  let result = schema.validate(item, rule: rule)
  XCTAssertTrue(
    result.isValid, "expected valid, got \(result.errors.map(\.description))", file: file,
    line: line)
  XCTAssertTrue(result.errors.isEmpty, file: file, line: line)
}

/// Asserts that `item` is rejected with errors of `kind` and returns them.
@discardableResult
func assertInvalid(
  _ source: String, _ item: CBORItem, rule: String? = nil,
  kind: CDDLValidationError.Kind = .mismatch,
  file: StaticString = #filePath, line: UInt = #line
) -> [CDDLValidationError] {
  guard let schema = parse(source, file: file, line: line) else { return [] }
  let result = schema.validate(item, rule: rule)
  XCTAssertFalse(result.isValid, "expected invalid", file: file, line: line)
  XCTAssertFalse(result.errors.isEmpty, "an invalid result carries errors", file: file, line: line)
  for error in result.errors {
    XCTAssertEqual(error.kind, kind, "\(error)", file: file, line: line)
  }
  return result.errors
}

/// Asserts that `source` fails to parse and returns the error.
@discardableResult
func assertParseError(
  _ source: String, line expectedLine: Int? = nil, column expectedColumn: Int? = nil,
  contains fragment: String? = nil,
  file: StaticString = #filePath, line: UInt = #line
) -> CDDLParseError? {
  do {
    _ = try CDDLSchema(source)
    XCTFail("expected a parse error for:\n\(source)", file: file, line: line)
    return nil
  } catch let error as CDDLParseError {
    if let expectedLine {
      XCTAssertEqual(error.line, expectedLine, "\(error)", file: file, line: line)
    }
    if let expectedColumn {
      XCTAssertEqual(error.column, expectedColumn, "\(error)", file: file, line: line)
    }
    if let fragment {
      XCTAssertTrue(error.message.contains(fragment), "\(error)", file: file, line: line)
    }
    return error
  } catch {
    XCTFail("unexpected error type: \(error)", file: file, line: line)
    return nil
  }
}
