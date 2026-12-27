import CBORLD
import Foundation
import XCTest

@testable import CBORLDMCP

final class MCPSafetyTests: XCTestCase {
  // MARK: File access

  /// An allowed directory, a directory outside it, and links between them.
  private struct Tree {
    let scratch: TemporaryDirectory
    let allowed: URL
    let outside: URL
    let sibling: URL
    let bytes: Data

    init() async throws {
      scratch = try TemporaryDirectory()
      allowed = try scratch.directory("allowed")
      outside = try scratch.directory("outside")
      // A sibling whose name merely starts with the allowed directory's name.
      sibling = try scratch.directory("allowed-not")
      bytes = try await Fixture.encoded()
      try bytes.write(to: allowed.appendingPathComponent("note.cborld"))
      try FileManager.default.createDirectory(
        at: allowed.appendingPathComponent("nested/deeper"), withIntermediateDirectories: true)
      try bytes.write(to: allowed.appendingPathComponent("nested/deeper/note.cborld"))
      try bytes.write(to: outside.appendingPathComponent("secret.cborld"))
      try bytes.write(to: sibling.appendingPathComponent("secret.cborld"))

      let manager = FileManager.default
      // Links that stay inside, and links that leave.
      try manager.createSymbolicLink(
        at: allowed.appendingPathComponent("inside-link.cborld"),
        withDestinationURL: allowed.appendingPathComponent("note.cborld"))
      try manager.createSymbolicLink(
        at: allowed.appendingPathComponent("escape-link.cborld"),
        withDestinationURL: outside.appendingPathComponent("secret.cborld"))
      try manager.createSymbolicLink(
        at: allowed.appendingPathComponent("escape-dir"), withDestinationURL: outside)
      try manager.createSymbolicLink(
        atPath: allowed.appendingPathComponent("relative-escape.cborld").path,
        withDestinationPath: "../outside/secret.cborld")
      try manager.createSymbolicLink(
        at: allowed.appendingPathComponent("dangling.cborld"),
        withDestinationURL: outside.appendingPathComponent("missing.cborld"))
      // A link outside that points in, used as the allowed directory itself.
      try manager.createSymbolicLink(
        at: scratch.url.appendingPathComponent("alias"), withDestinationURL: allowed)
    }

    func harness(limits: MCPLimits = .init()) throws -> Harness {
      try Harness(limits: limits, files: try MCPFileAccess(allowedDirectories: [allowed.path]))
    }
  }

  func testFileAccessIsOffByDefault() async throws {
    let tree = try await Tree()
    let harness = try Harness()
    let outcome = try await harness.call(
      "cborld_inspect", ["path": .string(tree.allowed.appendingPathComponent("note.cborld").path)])
    XCTAssertTrue(outcome.isError)
    XCTAssertEqual(outcome.errorCode, "ERR_FILE_ACCESS_DENIED")
    XCTAssertTrue(outcome.errorMessage?.contains("--allow-dir") ?? false)
    XCTAssertFalse(MCPFileAccess.none.isEnabled)
  }

  func testFilesInsideAnAllowedDirectoryAreReadable() async throws {
    let tree = try await Tree()
    let harness = try tree.harness()
    let digest = CBORLD.transportDigest(of: tree.bytes).description
    let readable = [
      "note.cborld",
      "nested/deeper/note.cborld",
      "nested/../note.cborld",
      "./nested/./deeper/../deeper/note.cborld",
      // A link whose target is also inside.
      "inside-link.cborld",
    ]
    for name in readable {
      let outcome = try await harness.call(
        "cborld_inspect", ["path": .string(tree.allowed.path + "/" + name)])
      XCTAssertFalse(outcome.isError, "\(name): \(outcome.texts.first ?? "")")
      XCTAssertEqual(outcome.json?["transportDigest"], .string(digest), name)
    }

    // Every tool that takes bytes takes a path.
    let path: JSONValue = .string(tree.allowed.appendingPathComponent("note.cborld").path)
    let decoded = try await harness.call(
      "cborld_decode", ["path": path, "contexts": Fixture.contexts])
    XCTAssertEqual(decoded.json, ["document": Fixture.document()])
    let hashed = try await harness.call("cborld_digest", ["path": path])
    XCTAssertEqual(hashed.json?["digest"], .string(digest))
    let verified = try await harness.call(
      "cborld_verify",
      ["path": path, "transport": .string(digest), "contexts": Fixture.contexts])
    XCTAssertEqual(verified.json?["valid"], true)
    let item = try await harness.call("cbor_decode", ["path": path])
    XCTAssertEqual(item.json?["item"]?["tag"], 51_997)
  }

  func testTraversalAndSymlinkEscapesAreDenied() async throws {
    let tree = try await Tree()
    let harness = try tree.harness()
    let allowed = tree.allowed.path
    let escapes = [
      // Plain paths outside.
      tree.outside.appendingPathComponent("secret.cborld").path,
      "/etc/hosts",
      "/",
      // `..` out of the allowed directory.
      allowed + "/../outside/secret.cborld",
      allowed + "/nested/../../outside/secret.cborld",
      allowed + "/nested/deeper/../../../outside/secret.cborld",
      // A sibling that shares the allowed directory's name as a prefix.
      tree.sibling.appendingPathComponent("secret.cborld").path,
      allowed + "-not/secret.cborld",
      // Symbolic links that leave: to a file, through a directory, relative.
      allowed + "/escape-link.cborld",
      allowed + "/escape-dir/secret.cborld",
      allowed + "/relative-escape.cborld",
      allowed + "/escape-dir/../outside/secret.cborld",
      // Things that do not exist, inside or outside, look the same.
      allowed + "/dangling.cborld",
      allowed + "/missing.cborld",
      tree.outside.appendingPathComponent("missing.cborld").path,
      // Relative and empty paths.
      "note.cborld",
      "../allowed/note.cborld",
      "",
      "~/note.cborld",
      "file://" + allowed + "/note.cborld",
    ]
    var messages = Set<String>()
    for path in escapes {
      for tool in ["cborld_inspect", "cbor_decode", "cborld_digest"] {
        let outcome = try await harness.call(tool, ["path": .string(path)])
        XCTAssertTrue(outcome.isError, "\(tool) read \(path)")
        XCTAssertEqual(outcome.errorCode, "ERR_FILE_ACCESS_DENIED", "\(tool) \(path)")
        XCTAssertNil(outcome.json?["transportDigest"], path)
        if path.hasPrefix("/") { messages.insert(outcome.errorMessage ?? "") }
      }
    }
    // A missing file and a forbidden file are indistinguishable, so a caller
    // cannot map what exists outside the allowed directories.
    XCTAssertEqual(messages.count, 1, "\(messages)")

    // The structural-fingerprint path reads JSON files through the same gate.
    try Data("{}".utf8).write(to: tree.outside.appendingPathComponent("doc.json"))
    let json = try await harness.call(
      "cborld_digest",
      ["kind": "structure", "path": .string(allowed + "/escape-dir/doc.json")])
    XCTAssertEqual(json.errorCode, "ERR_FILE_ACCESS_DENIED")
  }

  func testAPathWithAnEmbeddedNULIsDenied() async throws {
    let tree = try await Tree()
    let harness = try tree.harness()
    let outcome = try await harness.call(
      "cborld_inspect", ["path": .string(tree.allowed.path + "/note.cborld\u{0}/../../etc/hosts")])
    XCTAssertEqual(outcome.errorCode, "ERR_FILE_ACCESS_DENIED")
  }

  func testOnlyRegularFilesAreRead() async throws {
    let tree = try await Tree()
    let harness = try tree.harness()
    for path in [tree.allowed.path, tree.allowed.path + "/nested"] {
      let outcome = try await harness.call("cborld_inspect", ["path": .string(path)])
      XCTAssertTrue(outcome.isError)
      XCTAssertEqual(outcome.errorCode, "ERR_FILE_NOT_READABLE", path)
    }
  }

  func testAnAllowedDirectoryMayItselfBeReachedThroughALink() async throws {
    let tree = try await Tree()
    let alias = tree.scratch.url.appendingPathComponent("alias").path
    let access = try MCPFileAccess(allowedDirectories: [alias, alias, tree.allowed.path])
    // The link is resolved once, at startup, and duplicates collapse.
    XCTAssertEqual(access.allowedDirectories.count, 1)
    XCTAssertFalse(access.allowedDirectories[0].hasSuffix("alias"))
    let harness = try Harness(files: access)
    for path in [alias + "/note.cborld", tree.allowed.path + "/note.cborld"] {
      let outcome = try await harness.call("cborld_inspect", ["path": .string(path)])
      XCTAssertFalse(outcome.isError, path)
    }
    let outside = try await harness.call(
      "cborld_inspect", ["path": .string(alias + "/../outside/secret.cborld")])
    XCTAssertEqual(outside.errorCode, "ERR_FILE_ACCESS_DENIED")
  }

  func testAnAllowedDirectoryMustExistAndBeADirectory() async throws {
    let tree = try await Tree()
    XCTAssertThrowsError(
      try MCPFileAccess(allowedDirectories: [tree.scratch.url.path + "/no-such-directory"]))
    XCTAssertThrowsError(
      try MCPFileAccess(allowedDirectories: [tree.allowed.path + "/note.cborld"]))
    XCTAssertEqual(try MCPFileAccess(allowedDirectories: []), .none)
  }

  func testAJSONFileInsideAnAllowedDirectoryCanBeFingerprinted() async throws {
    let tree = try await Tree()
    let harness = try tree.harness()
    try Fixture.context.data().write(to: tree.allowed.appendingPathComponent("context.json"))
    try Data("not json".utf8).write(to: tree.allowed.appendingPathComponent("broken.json"))
    let outcome = try await harness.call(
      "cborld_digest",
      ["kind": "context", "path": .string(tree.allowed.path + "/context.json")])
    XCTAssertEqual(
      outcome.json?["digest"],
      .string(try CBORLD.contextFingerprint(of: Fixture.context).description))
    let broken = try await harness.call(
      "cborld_digest",
      ["kind": "structure", "path": .string(tree.allowed.path + "/broken.json")])
    XCTAssertEqual(broken.errorCode, "ERR_INVALID_ARGUMENTS")
  }

  // MARK: Input limits

  func testInputsOverTheLimitAreRejectedInEveryForm() async throws {
    let tree = try await Tree()
    let limit = 256
    let harness = try tree.harness(limits: .init(maximumInputBytes: limit))
    let exact = Data(repeating: 0x00, count: limit)
    let over = Data(repeating: 0x00, count: limit + 1)
    try exact.write(to: tree.allowed.appendingPathComponent("exact.bin"))
    try over.write(to: tree.allowed.appendingPathComponent("over.bin"))

    let accepted: [JSONValue] = [
      ["hex": .string(Fixture.hex(exact))],
      ["base64": .string(exact.base64EncodedString())],
      ["path": .string(tree.allowed.path + "/exact.bin")],
    ]
    for arguments in accepted {
      let outcome = try await harness.call("cborld_digest", arguments)
      XCTAssertFalse(outcome.isError, "\(arguments)")
      XCTAssertEqual(
        outcome.json?["digest"], .string(CBORLD.transportDigest(of: exact).description))
    }

    let rejected: [JSONValue] = [
      ["hex": .string(Fixture.hex(over))],
      ["base64": .string(over.base64EncodedString())],
      ["path": .string(tree.allowed.path + "/over.bin")],
    ]
    for arguments in rejected {
      for tool in ["cborld_digest", "cborld_inspect", "cbor_decode", "cborld_decode"] {
        let outcome = try await harness.call(tool, arguments)
        XCTAssertTrue(outcome.isError, "\(tool) \(arguments)")
        XCTAssertEqual(outcome.errorCode, "ERR_RESOURCE_LIMIT", "\(tool) \(arguments)")
        XCTAssertTrue(outcome.errorMessage?.contains("\(limit)") ?? false)
      }
    }
  }

  func testInlineDocumentsOverTheLimitAreRejected() async throws {
    let harness = try Harness(
      limits: .init(maximumInputBytes: 256, maximumMessageBytes: 1_048_576))
    let large: JSONValue = ["text": .string(String(repeating: "x", count: 300))]

    let encode = try await harness.call("cborld_encode", ["document": large, "registryEntry": 0])
    XCTAssertEqual(encode.errorCode, "ERR_RESOURCE_LIMIT")
    XCTAssertTrue(encode.errorMessage?.hasPrefix("document is") ?? false)

    let digest = try await harness.call("cborld_digest", ["kind": "structure", "document": large])
    XCTAssertEqual(digest.errorCode, "ERR_RESOURCE_LIMIT")

    let contexts = try await harness.call(
      "cborld_encode", ["document": [:], "contexts": ["https://example.com/big": large]])
    XCTAssertEqual(contexts.errorCode, "ERR_RESOURCE_LIMIT")
    XCTAssertTrue(contexts.errorMessage?.hasPrefix("contexts is") ?? false)

    let manifest = try await harness.call(
      "cborld_verify", ["hex": "00", "manifest": large])
    XCTAssertEqual(manifest.errorCode, "ERR_RESOURCE_LIMIT")

    let small = try await harness.call(
      "cborld_encode", ["document": ["text": "x"], "registryEntry": 0])
    XCTAssertFalse(small.isError)
  }

  func testTheLibraryLimitsFollowTheServerInputLimit() {
    let context = MCPToolContext(
      limits: .init(maximumInputBytes: 4_096), files: .none, protocolVersion: "2026-07-28")
    XCTAssertEqual(context.decodingConfiguration().limits.maximumInputBytes, 4_096)
    XCTAssertEqual(context.decodingConfiguration(.permissive).limits.maximumInputBytes, 4_096)
    XCTAssertTrue(context.decodingConfiguration().limits.rejectDuplicateMapKeys)
    XCTAssertFalse(context.decodingConfiguration().limits.allowsIndefiniteLengthItems)
    XCTAssertEqual(
      context.decodingConfiguration(.untrustedDeterministic).policy, .strict)
    // The server limit never raises a preset's own bound.
    let generous = MCPToolContext(
      limits: .init(maximumInputBytes: .max), files: .none, protocolVersion: "2026-07-28")
    XCTAssertEqual(
      generous.decodingConfiguration().limits.maximumInputBytes,
      CBORLDDecodingConfiguration.untrustedCompatible.limits.maximumInputBytes)
  }

  // MARK: Output limits

  func testOversizeOutputIsCutAndSaysSo() async throws {
    let limit = 2_048
    let harness = try Harness(limits: .init(maximumOutputBytes: limit))
    // A 4,000-byte string renders as 8,000 hexadecimal digits.
    let bytes = try CBORItem.bytes(Data(repeating: 0xAB, count: 4_000)).encoded()
    let outcome = try await harness.call("cbor_decode", ["hex": .string(Fixture.hex(bytes))])
    XCTAssertFalse(outcome.isError)
    XCTAssertEqual(outcome.texts.count, 2)
    XCTAssertLessThanOrEqual(outcome.textBytes, limit)

    let notice = try JSONValue(data: Data(try XCTUnwrap(outcome.texts.last).utf8))
    XCTAssertEqual(notice["truncated"], true)
    XCTAssertEqual(notice["limitBytes"], .integer(Int64(limit)))
    let returned = try XCTUnwrap(notice["returnedBytes"]?.intValue)
    let total = try XCTUnwrap(notice["totalBytes"]?.intValue)
    XCTAssertEqual(returned, outcome.texts[0].utf8.count)
    XCTAssertGreaterThan(returned, 0)
    XCTAssertGreaterThan(total, 8_000)
    XCTAssertLessThan(returned, total)
    // What was kept is the start of the real output, and no structured copy
    // slips past the limit.
    XCTAssertTrue(outcome.texts[0].hasPrefix("{\"byteCount\":4003,\"item\":{\"bytes\":\"abab"))
    XCTAssertNil(outcome.result["structuredContent"])

    // The whole response stays in proportion to the limit.
    let response = try await harness.data([
      "jsonrpc": "2.0", "id": 1, "method": "tools/call",
      "params": [
        "name": "cbor_decode", "arguments": ["hex": .string(Fixture.hex(bytes))],
        "_meta": Harness.modernMeta,
      ],
    ])
    XCTAssertLessThan(response.count, 2 * limit)
  }

  func testOutputWithinTheLimitIsNeverMarkedTruncated() async throws {
    let harness = try Harness(limits: .init(maximumOutputBytes: 2_048))
    let outcome = try await harness.call("cbor_decode", ["hex": "83010203"])
    XCTAssertEqual(outcome.texts.count, 1)
    XCTAssertEqual(outcome.json, ["byteCount": 4, "item": [1, 2, 3]])
    XCTAssertEqual(outcome.result["structuredContent"], outcome.json)
  }

  func testStructuredContentIsDroppedBeforeTextIsCut() async throws {
    let limit = 2_048
    let harness = try Harness(limits: .init(maximumOutputBytes: limit))
    // About 1,250 bytes of text: it fits once, but not twice.
    let bytes = try CBORItem.bytes(Data(repeating: 0x11, count: 600)).encoded()
    let outcome = try await harness.call("cbor_decode", ["hex": .string(Fixture.hex(bytes))])
    XCTAssertEqual(outcome.texts.count, 1)
    XCTAssertGreaterThan(outcome.textBytes, limit / 2)
    XCTAssertEqual(outcome.json?["item"]?["bytes"]?.stringValue?.count, 1_200)
    XCTAssertNil(outcome.result["structuredContent"])
  }

  func testEncodedBytesAreNeverCut() async throws {
    let harness = try Harness(limits: .init(maximumOutputBytes: 1_024))
    let large: JSONValue = ["text": .string(String(repeating: "x", count: 2_000))]
    for output in ["hex", "base64"] {
      let outcome = try await harness.call(
        "cborld_encode", ["document": large, "registryEntry": 0, "output": .string(output)])
      XCTAssertTrue(outcome.isError, output)
      XCTAssertEqual(outcome.errorCode, "ERR_RESOURCE_LIMIT", output)
      XCTAssertEqual(outcome.texts.count, 1)
      XCTAssertNil(outcome.json?[output])
    }
    // The manifest counts toward the same limit.
    let withManifest = try await harness.call(
      "cborld_encode",
      [
        "document": ["text": .string(String(repeating: "x", count: 220))], "registryEntry": 0,
        "includeManifest": true,
      ])
    XCTAssertTrue(withManifest.isError)
    XCTAssertEqual(withManifest.errorCode, "ERR_RESOURCE_LIMIT")
  }

  func testTextIsCutOnACharacterBoundary() async throws {
    XCTAssertEqual(MCPServer.prefix(of: "héllo", maximumBytes: 2), "h")
    XCTAssertEqual(MCPServer.prefix(of: "héllo", maximumBytes: 3), "hé")
    XCTAssertEqual(MCPServer.prefix(of: "日本語", maximumBytes: 5), "日")
    XCTAssertEqual(MCPServer.prefix(of: "😀", maximumBytes: 3), "")
    XCTAssertEqual(MCPServer.prefix(of: "abc", maximumBytes: 0), "")
    XCTAssertEqual(MCPServer.prefix(of: "abc", maximumBytes: 10), "abc")

    // Through the server: multi-byte text never comes back as broken UTF-8.
    let limit = 1_024
    let harness = try Harness(limits: .init(maximumOutputBytes: limit))
    let text = String(repeating: "日本語", count: 400)
    let bytes = try CBORItem.text(text).encoded()
    let request: JSONValue = [
      "jsonrpc": "2.0", "id": 1, "method": "tools/call",
      "params": [
        "name": "cbor_decode", "arguments": ["hex": .string(Fixture.hex(bytes))],
        "_meta": Harness.modernMeta,
      ],
    ]
    let data = try await harness.data(request)
    XCTAssertNotNil(String(data: data, encoding: .utf8))
    let outcome = try ToolOutcome(try JSONValue(data: data))
    XCTAssertLessThanOrEqual(outcome.textBytes, limit)
    XCTAssertFalse(outcome.texts[0].unicodeScalars.contains("\u{FFFD}"))
    XCTAssertEqual(
      try JSONValue(data: Data(outcome.texts[1].utf8))["returnedBytes"]?.intValue,
      outcome.texts[0].utf8.count)
  }

  func testLimitsHaveSaneFloorsAndDerivedMessageSize() {
    XCTAssertEqual(MCPLimits().maximumInputBytes, 1_048_576)
    XCTAssertEqual(MCPLimits().maximumOutputBytes, 262_144)
    XCTAssertEqual(MCPLimits().maximumMessageBytes, 4 * 1_048_576 + 65_536)
    XCTAssertEqual(MCPLimits(maximumOutputBytes: 1).maximumOutputBytes, 1_024)
    XCTAssertEqual(MCPLimits(maximumInputBytes: -5).maximumInputBytes, 0)
    XCTAssertEqual(MCPLimits(maximumInputBytes: .max).maximumMessageBytes, .max)
    XCTAssertEqual(MCPLimits(maximumMessageBytes: 5_000).maximumMessageBytes, 5_000)
  }

  // MARK: Byte text

  func testHexAndBase64Parsing() throws {
    XCTAssertEqual(
      try ByteText.bytes(fromHex: " 0xDE ad\nBE\tef ", maximumBytes: 4),
      Data([0xDE, 0xAD, 0xBE, 0xEF]))
    XCTAssertEqual(try ByteText.bytes(fromHex: "", maximumBytes: 0), Data())
    XCTAssertThrowsError(try ByteText.bytes(fromHex: "deadbeef", maximumBytes: 3))
    XCTAssertEqual(try ByteText.bytes(fromHex: "0x", maximumBytes: 0), Data())
    XCTAssertThrowsError(try ByteText.bytes(fromHex: "dé", maximumBytes: 8))
    XCTAssertEqual(ByteText.hex(Data([0x00, 0x0F, 0xF0, 0xFF])), "000ff0ff")

    let bytes = Data([0xFB, 0xFF, 0xFE, 0x01])
    XCTAssertEqual(try ByteText.bytes(fromBase64: "+//+AQ==", maximumBytes: 4), bytes)
    XCTAssertEqual(try ByteText.bytes(fromBase64: "-__-AQ", maximumBytes: 4), bytes)
    XCTAssertEqual(try ByteText.bytes(fromBase64: " -__-\nAQ== ", maximumBytes: 4), bytes)
    XCTAssertEqual(try ByteText.bytes(fromBase64: "", maximumBytes: 0), Data())
    XCTAssertThrowsError(try ByteText.bytes(fromBase64: "+//+AQ==", maximumBytes: 3))
    XCTAssertThrowsError(try ByteText.bytes(fromBase64: "!!!!", maximumBytes: 8))
    // Every length up to a few blocks survives the size pre-check.
    for count in 0..<40 {
      let data = Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 37) })
      XCTAssertEqual(
        try ByteText.bytes(fromBase64: data.base64EncodedString(), maximumBytes: count), data)
      XCTAssertEqual(try ByteText.bytes(fromHex: ByteText.hex(data), maximumBytes: count), data)
      if count > 0 {
        XCTAssertThrowsError(
          try ByteText.bytes(fromBase64: data.base64EncodedString(), maximumBytes: count - 1))
      }
    }
  }

  // MARK: Registering tools

  /// A tool with a configurable schema and behavior.
  private struct StubTool: MCPTool {
    var name = "stub"
    var description = "A test tool."
    var inputSchema: JSONValue = ["type": "object", "additionalProperties": false]
    var behavior: @Sendable (JSONValue, MCPToolContext) async throws -> MCPToolResult = { _, _ in
      .text("ok")
    }

    func call(_ arguments: JSONValue, context: MCPToolContext) async throws -> MCPToolResult {
      try await behavior(arguments, context)
    }
  }

  private struct UnexpectedFailure: Error {}

  func testAdditionalToolsAreListedAfterTheBuiltInOnesAndCallable() async throws {
    var echo = StubTool()
    echo.name = "echo.text-v2"
    echo.inputSchema = [
      "type": "object",
      "properties": ["text": ["type": "string", "maxLength": 5]],
      "required": ["text"],
      "additionalProperties": false,
    ]
    echo.behavior = { arguments, context in
      .text("\(arguments["text"]?.stringValue ?? "")@\(context.protocolVersion)")
    }
    let harness = try Harness(tools: CBORLDTools.all + [echo])
    let list = try await harness.modern("tools/list")
    let tools = try XCTUnwrap(list["result"]?["tools"]?.arrayValue)
    XCTAssertEqual(tools.count, 7)
    XCTAssertEqual(tools.last?["name"], "echo.text-v2")
    // A tool without a title or annotations is listed without them.
    XCTAssertNil(tools.last?["title"])
    XCTAssertNil(tools.last?["annotations"])

    let outcome = try await harness.call("echo.text-v2", ["text": "hi"])
    XCTAssertEqual(outcome.texts, ["hi@2026-07-28"])
    XCTAssertNil(outcome.result["structuredContent"])

    // The server enforces the tool's schema before the tool runs.
    let tooLong = try await harness.call("echo.text-v2", ["text": "longer"])
    XCTAssertEqual(tooLong.errorCode, "ERR_INVALID_ARGUMENTS")
    let missing = try await harness.call("echo.text-v2")
    XCTAssertEqual(missing.errorCode, "ERR_INVALID_ARGUMENTS")

    try await harness.initialize("2025-06-18")
    let legacy = try ToolOutcome(
      try await harness.request(
        "tools/call", ["name": "echo.text-v2", "arguments": ["text": "old"]]))
    XCTAssertEqual(legacy.texts, ["old@2025-06-18"])
  }

  func testRegistrationRejectsBadNamesAndSchemas() throws {
    func register(_ change: (inout StubTool) -> Void) throws {
      var tool = StubTool()
      change(&tool)
      _ = try MCPServer(tools: [tool])
    }
    for name in ["", "has space", "comma,name", "naïve", String(repeating: "n", count: 129)] {
      XCTAssertThrowsError(try register { $0.name = name }, name) { error in
        XCTAssertTrue(error is MCPRegistrationError)
      }
    }
    XCTAssertNoThrow(try register { $0.name = String(repeating: "n", count: 128) })
    XCTAssertNoThrow(try register { $0.name = "A.b_c-9" })
    XCTAssertThrowsError(try MCPServer(tools: [StubTool(), StubTool()])) { error in
      XCTAssertEqual((error as? MCPRegistrationError)?.toolName, "stub")
    }
    XCTAssertThrowsError(try MCPServer(tools: CBORLDTools.all + [CBORLDTools.all[0]]))

    let badSchemas: [JSONValue] = [
      "object",
      [:],
      ["type": "array"],
      ["type": ["object", "null"]],
      // A keyword the server cannot enforce is refused, not ignored.
      ["type": "object", "properties": ["a": ["type": "string", "pattern": "^a"]]],
      ["type": "object", "patternProperties": [:]],
      ["type": "object", "$ref": "https://example.com/schema.json"],
      ["type": "object", "$schema": "http://json-schema.org/draft-07/schema#"],
      ["type": "object", "properties": ["a": ["type": "text"]]],
      ["type": "object", "properties": ["a": 5]],
      ["type": "object", "required": "a"],
      ["type": "object", "properties": ["a": ["enum": []]]],
      ["type": "object", "properties": ["a": ["minLength": -1]]],
      ["type": "object", "properties": ["a": ["anyOf": []]]],
    ]
    for schema in badSchemas {
      XCTAssertThrowsError(try register { $0.inputSchema = schema }, "\(schema)") { error in
        XCTAssertTrue((error as? MCPRegistrationError)?.reason.contains("input schema") ?? false)
      }
    }
    XCTAssertNoThrow(
      try register {
        $0.inputSchema = [
          "$schema": "https://json-schema.org/draft/2020-12/schema",
          "type": "object", "title": "T", "description": "D",
          "properties": [
            "a": ["type": "string", "format": "uri", "x-mcp-header": "A", "default": "x"]
          ],
        ]
      })
    XCTAssertTrue(MCPServer.supportedSchemaKeywords.contains("additionalProperties"))
    XCTAssertFalse(MCPServer.supportedSchemaKeywords.contains("pattern"))
  }

  func testAToolFailureOfAnyKindIsAResult() async throws {
    var tool = StubTool()
    tool.inputSchema = [
      "type": "object", "properties": ["mode": ["type": "string"]], "additionalProperties": false,
    ]
    tool.behavior = { arguments, _ in
      switch arguments["mode"]?.stringValue {
      case "tool": throw MCPToolError(code: "ERR_STUB", message: "stub failed", diagnostic: "here")
      case "library": throw CBORLDError(code: .invalidInput, message: "library failed")
      case "unexpected": throw UnexpectedFailure()
      case "nan-json": return try .json(["value": .number(.nan)])
      case "nan-structured":
        return MCPToolResult(content: [.text("x")], structuredContent: .number(.infinity))
      case "blocks":
        return MCPToolResult(content: [
          .text(String(repeating: "a", count: 700)), .text(String(repeating: "b", count: 700)),
          .text(String(repeating: "c", count: 700)),
        ])
      case "failed": return .failure(code: "ERR_DECLARED", message: "declared")
      default: return .text("fine")
      }
    }
    let harness = try Harness(tools: [tool], limits: .init(maximumOutputBytes: 1_024))

    let toolError = try await harness.call("stub", ["mode": "tool"])
    XCTAssertTrue(toolError.isError)
    XCTAssertEqual(
      toolError.json,
      ["error": ["code": "ERR_STUB", "message": "stub failed", "diagnostic": "here"]])

    let libraryError = try await harness.call("stub", ["mode": "library"])
    XCTAssertEqual(libraryError.errorCode, "ERR_INVALID_INPUT")
    XCTAssertEqual(libraryError.errorMessage, "library failed")

    // An unanticipated error does not leak its description to the model.
    let unexpected = try await harness.call("stub", ["mode": "unexpected"])
    XCTAssertTrue(unexpected.isError)
    XCTAssertEqual(unexpected.errorCode, "ERR_INTERNAL")
    XCTAssertFalse(unexpected.texts[0].contains("UnexpectedFailure"))

    let nan = try await harness.call("stub", ["mode": "nan-json"])
    XCTAssertTrue(nan.isError)
    XCTAssertEqual(nan.errorCode, "ERR_INTERNAL")

    // Structured content that JSON cannot carry is left out; the text stands.
    let structured = try await harness.call("stub", ["mode": "nan-structured"])
    XCTAssertEqual(structured.texts, ["x"])
    XCTAssertNil(structured.result["structuredContent"])

    let declared = try await harness.call("stub", ["mode": "failed"])
    XCTAssertTrue(declared.isError)
    XCTAssertEqual(declared.errorCode, "ERR_DECLARED")

    // Several blocks share one limit; whole blocks past it are dropped.
    let blocks = try await harness.call("stub", ["mode": "blocks"])
    XCTAssertLessThanOrEqual(blocks.textBytes, 1_024)
    XCTAssertEqual(blocks.texts.count, 3)
    XCTAssertEqual(blocks.texts[0], String(repeating: "a", count: 700))
    XCTAssertEqual(blocks.texts[1], String(repeating: "b", count: 68))
    let notice = try JSONValue(data: Data(blocks.texts[2].utf8))
    XCTAssertEqual(notice["truncated"], true)
    XCTAssertEqual(notice["returnedBytes"], 768)
    XCTAssertEqual(notice["totalBytes"], 2_100)

    let fine = try await harness.call("stub")
    XCTAssertFalse(fine.isError)
    XCTAssertEqual(fine.texts, ["fine"])
  }

  // MARK: Schema validation

  func testSchemaValidation() {
    let schema: JSONValue = [
      "type": "object",
      "properties": [
        "name": ["type": "string", "minLength": 2, "maxLength": 4],
        "count": ["type": "integer", "minimum": 1, "maximum": 10],
        "ratio": ["type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1],
        "mode": ["enum": ["a", "b", 3]],
        "fixed": ["const": true],
        "list": ["type": "array", "items": ["type": "integer"], "minItems": 1, "maxItems": 2],
        "map": [
          "type": "object", "additionalProperties": ["type": "string"], "minProperties": 1,
          "maxProperties": 2,
        ],
        "either": ["anyOf": [["type": "string"], ["type": "null"]]],
        "one": ["oneOf": [["type": "integer"], ["type": "number", "minimum": 5]]],
        "all": ["allOf": [["type": "integer"], ["minimum": 3]]],
        "notString": ["not": ["type": "string"]],
        "never": false,
        "anything": true,
      ],
      "required": ["name"],
      "additionalProperties": false,
    ]
    func check(_ instance: JSONValue) -> String? {
      JSONSchemaValidator.violation(of: instance, against: schema)
    }
    let valid: [JSONValue] = [
      ["name": "ab"],
      ["name": "abcd", "count": 10, "ratio": 0.5, "mode": 3, "fixed": true, "list": [1, 2]],
      ["name": "ab", "count": 2.0],
      ["name": "ab", "map": ["k": "v"], "either": .null, "one": 2, "all": 3, "notString": 1],
      ["name": "ab", "one": 7.5, "anything": ["x": [1, "y"]]],
      // Length counts characters, not bytes.
      ["name": "日本語😀"],
    ]
    for instance in valid { XCTAssertNil(check(instance), "\(instance)") }

    let invalid: [(JSONValue, String)] = [
      ([:], "missing the required property \"name\""),
      ("name", "arguments must be object, not string"),
      (["name": 1], "arguments.name must be string, not integer"),
      (["name": "a"], "at least 2 characters"),
      (["name": "abcde"], "at most 4 characters"),
      (["name": "ab", "count": 0], "arguments.count must be at least 1"),
      (["name": "ab", "count": 11], "arguments.count must be at most 10"),
      (["name": "ab", "count": 1.5], "arguments.count must be integer, not number"),
      (["name": "ab", "count": "3"], "arguments.count must be integer, not string"),
      (["name": "ab", "ratio": 0], "greater than 0"),
      (["name": "ab", "ratio": 1], "less than 1"),
      (["name": "ab", "mode": "c"], "arguments.mode must be one of \"a\", \"b\", 3"),
      (["name": "ab", "fixed": false], "arguments.fixed must be true"),
      (["name": "ab", "list": []], "at least 1 items"),
      (["name": "ab", "list": [1, 2, 3]], "at most 2 items"),
      (["name": "ab", "list": [1, "x"]], "arguments.list[1] must be integer, not string"),
      (["name": "ab", "map": [:]], "at least 1 properties"),
      (["name": "ab", "map": ["a": "1", "b": "2", "c": "3"]], "at most 2 properties"),
      (["name": "ab", "map": ["a": 1]], "arguments.map.a must be string, not integer"),
      (["name": "ab", "either": 5], "does not match any of the allowed forms"),
      (["name": "ab", "one": 7], "more than one of the mutually exclusive forms"),
      (["name": "ab", "one": "x"], "does not match any of the allowed forms"),
      (["name": "ab", "all": 2], "arguments.all must be at least 3"),
      (["name": "ab", "notString": "s"], "a form that is not allowed"),
      (["name": "ab", "never": 1], "arguments.never is not allowed"),
      (["name": "ab", "extra": 1], "unknown property \"extra\""),
    ]
    for (instance, fragment) in invalid {
      let violation = check(instance)
      XCTAssertTrue(
        violation?.contains(fragment) ?? false,
        "\(instance): \(violation ?? "no violation") does not mention \(fragment)")
    }
  }
}
