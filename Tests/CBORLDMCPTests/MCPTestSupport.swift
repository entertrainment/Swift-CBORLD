import CBORLD
import Foundation
import XCTest

@testable import CBORLDMCP

/// A server driven in-process through ``MCPServer/handle(_:)``.
struct Harness {
  static let modernMeta: JSONValue = [
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": ["name": "tests", "version": "1.0"],
    "io.modelcontextprotocol/clientCapabilities": [:],
  ]

  let server: MCPServer

  init(
    tools: [any MCPTool] = CBORLDTools.all,
    limits: MCPLimits = .init(),
    files: MCPFileAccess = .none
  ) throws {
    server = try MCPServer(tools: tools, configuration: .init(limits: limits, files: files))
  }

  /// Sends raw bytes and returns the raw response.
  func raw(_ text: String) async -> Data? {
    await server.handle(Data(text.utf8))
  }

  /// Sends raw text and parses the response, which must exist.
  func parsed(
    _ text: String, file: StaticString = #filePath, line: UInt = #line
  ) async throws -> JSONValue {
    let data = await server.handle(Data(text.utf8))
    return try JSONValue(data: try XCTUnwrap(data, text, file: file, line: line))
  }

  /// Sends one message and returns the raw response, which must exist.
  func data(
    _ message: JSONValue, file: StaticString = #filePath, line: UInt = #line
  ) async throws -> Data {
    let data = await server.handle(try message.data())
    return try XCTUnwrap(data, file: file, line: line)
  }

  /// The tools a legacy `tools/list` reports.
  func listedTools(
    file: StaticString = #filePath, line: UInt = #line
  ) async throws -> [JSONValue] {
    let response = try await request("tools/list", file: file, line: line)
    return try XCTUnwrap(response["result"]?["tools"]?.arrayValue, file: file, line: line)
  }

  /// Sends one message and parses the response, which must be a single line.
  func send(
    _ message: JSONValue, file: StaticString = #filePath, line: UInt = #line
  ) async throws -> JSONValue? {
    guard let data = await server.handle(try message.data()) else { return nil }
    XCTAssertFalse(data.contains(0x0A), "a response must be one line", file: file, line: line)
    return try JSONValue(data: data)
  }

  /// Sends a request without per-request metadata (legacy semantics).
  func request(
    _ method: String, _ parameters: JSONValue? = nil, id: JSONValue = 1,
    file: StaticString = #filePath, line: UInt = #line
  ) async throws -> JSONValue {
    var message: [String: JSONValue] = ["jsonrpc": "2.0", "id": id, "method": .string(method)]
    if let parameters { message["params"] = parameters }
    let response = try await send(.object(message), file: file, line: line)
    return try XCTUnwrap(response, "a request must be answered", file: file, line: line)
  }

  /// Sends a request that carries revision 2026-07-28 metadata.
  func modern(
    _ method: String, _ parameters: [String: JSONValue] = [:], id: JSONValue = 1,
    file: StaticString = #filePath, line: UInt = #line
  ) async throws -> JSONValue {
    var parameters = parameters
    parameters["_meta"] = Self.modernMeta
    return try await request(method, .object(parameters), id: id, file: file, line: line)
  }

  /// Completes the legacy handshake.
  func initialize(
    _ version: String = "2025-11-25", file: StaticString = #filePath, line: UInt = #line
  ) async throws {
    let response = try await request(
      "initialize",
      [
        "protocolVersion": .string(version), "capabilities": [:],
        "clientInfo": ["name": "tests", "version": "1.0"],
      ], file: file, line: line)
    XCTAssertEqual(
      response["result"]?["protocolVersion"], .string(version), file: file, line: line)
    let acknowledgement = try await send(
      ["jsonrpc": "2.0", "method": "notifications/initialized"], file: file, line: line)
    XCTAssertNil(acknowledgement, file: file, line: line)
  }

  /// Calls a tool statelessly and returns its result.
  func call(
    _ name: String, _ arguments: JSONValue = [:],
    file: StaticString = #filePath, line: UInt = #line
  ) async throws -> ToolOutcome {
    let response = try await modern(
      "tools/call", ["name": .string(name), "arguments": arguments], file: file, line: line)
    return try ToolOutcome(response, file: file, line: line)
  }
}

/// A parsed `CallToolResult`.
struct ToolOutcome {
  let result: JSONValue
  let isError: Bool
  /// The text of each content block.
  let texts: [String]
  /// The first content block parsed as JSON, when it is JSON.
  let json: JSONValue?

  init(_ response: JSONValue, file: StaticString = #filePath, line: UInt = #line) throws {
    XCTAssertNil(response["error"], "expected a tool result", file: file, line: line)
    result = try XCTUnwrap(response["result"], file: file, line: line)
    guard case .bool(let isError)? = result["isError"] else {
      XCTFail("isError is missing", file: file, line: line)
      throw CancellationError()
    }
    self.isError = isError
    let blocks = try XCTUnwrap(result["content"]?.arrayValue, file: file, line: line)
    texts = try blocks.map { block in
      XCTAssertEqual(block["type"], "text", file: file, line: line)
      return try XCTUnwrap(block["text"]?.stringValue, file: file, line: line)
    }
    json = texts.first.flatMap { try? JSONValue(data: Data($0.utf8)) }
  }

  /// The library or server error code of a failed call.
  var errorCode: String? { json?["error"]?["code"]?.stringValue }
  var errorMessage: String? { json?["error"]?["message"]?.stringValue }

  /// The total size of the text the result carries.
  var textBytes: Int { texts.reduce(0) { $0 + $1.utf8.count } }
}

extension JSONValue {
  /// Member access for assertions on responses.
  subscript(key: String) -> JSONValue? { objectValue?[key] }

  subscript(index: Int) -> JSONValue? {
    guard let array = arrayValue, array.indices.contains(index) else { return nil }
    return array[index]
  }

  var intValue: Int? {
    if case .integer(let value) = self { Int(value) } else { nil }
  }

  var boolValue: Bool? {
    if case .bool(let value) = self { value } else { nil }
  }
}

/// The CBOR-LD fixtures the tool tests share.
enum Fixture {
  static let contextURL = "https://example.com/contexts/notes-v1"
  static let context: JSONValue = [
    "@context": [
      "type": "@type",
      "Note": "https://example.com/Note",
      "summary": "https://example.com/summary",
    ]
  ]
  static let contexts: JSONValue = [contextURL: context]

  static func document(_ summary: String = "From an agent") -> JSONValue {
    ["@context": .string(contextURL), "type": "Note", "summary": .string(summary)]
  }

  /// The library's own compressed encoding of `document`.
  static func encoded(_ document: JSONValue = document()) async throws -> Data {
    let registry = CBORLDContextRegistry(documents: [contextURL: context])
    return try await CBORLD.encode(
      document,
      options: .init(registryEntryID: 1, contextDocumentLoader: registry.contextDocumentLoader))
  }

  static func hex(_ bytes: Data) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
  }
}

/// A scratch directory removed when the test ends.
final class TemporaryDirectory {
  let url: URL

  init() throws {
    url = FileManager.default.temporaryDirectory
      .appendingPathComponent("cborld-mcp-tests-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
  }

  deinit {
    try? FileManager.default.removeItem(at: url)
  }

  func directory(_ name: String) throws -> URL {
    let directory = url.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    return directory
  }
}
