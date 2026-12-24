import CBORLD
import Foundation
import XCTest

@testable import CBORLDMCP

final class MCPProtocolTests: XCTestCase {
  private let expectedTools = [
    "cborld_inspect", "cborld_decode", "cborld_encode", "cborld_digest", "cborld_verify",
    "cbor_decode",
  ]

  // MARK: Legacy lifecycle

  func testLegacyLifecycleFromInitializeToToolCall() async throws {
    let harness = try Harness()
    let response = try await harness.request(
      "initialize",
      [
        "protocolVersion": "2025-11-25", "capabilities": [:],
        "clientInfo": ["name": "tests", "version": "1.0"],
      ], id: "init-1")
    XCTAssertEqual(response["jsonrpc"], "2.0")
    XCTAssertEqual(response["id"], "init-1")
    let result = try XCTUnwrap(response["result"])
    XCTAssertEqual(result["protocolVersion"], "2025-11-25")
    XCTAssertEqual(result["capabilities"], ["tools": ["listChanged": false]])
    XCTAssertEqual(result["serverInfo"]?["name"], "cborld-mcp")
    XCTAssertEqual(result["serverInfo"]?["version"], .string(MCPServer.version))
    XCTAssertEqual(result["instructions"], .string(MCPServer.defaultInstructions))
    // The handshake belongs to the earlier revisions, which have no result type.
    XCTAssertNil(result["resultType"])

    let ready = try await harness.send(["jsonrpc": "2.0", "method": "notifications/initialized"])
    XCTAssertNil(ready)

    let ping = try await harness.request("ping", id: 2)
    XCTAssertEqual(ping, ["jsonrpc": "2.0", "id": 2, "result": [:]])

    let list = try await harness.request("tools/list", id: 3)
    XCTAssertEqual(list["result"]?["tools"]?.arrayValue?.count, expectedTools.count)
    XCTAssertNil(list["result"]?["ttlMs"])

    let call = try await harness.request(
      "tools/call", ["name": "cbor_decode", "arguments": ["hex": "83010203"]], id: 4)
    let outcome = try ToolOutcome(call)
    XCTAssertFalse(outcome.isError)
    XCTAssertEqual(outcome.json, ["byteCount": 4, "item": [1, 2, 3]])
    XCTAssertEqual(outcome.result["structuredContent"], outcome.json)
  }

  func testInitializeAnswersEverySupportedVersionWithItself() async throws {
    for version in MCPProtocol.legacyVersions {
      let harness = try Harness()
      let response = try await harness.request(
        "initialize", ["protocolVersion": .string(version), "capabilities": [:]])
      XCTAssertEqual(response["result"]?["protocolVersion"], .string(version))
    }
  }

  func testInitializeAnswersAnUnsupportedVersionWithTheNewestHandshakeVersion() async throws {
    // 2026-07-28 has no handshake, so `initialize` cannot negotiate it either.
    for version in ["1999-01-01", "2026-07-28", "not-a-version", ""] {
      let harness = try Harness()
      let response = try await harness.request(
        "initialize", ["protocolVersion": .string(version), "capabilities": [:]])
      XCTAssertEqual(response["result"]?["protocolVersion"], "2025-11-25", version)
    }
  }

  func testInitializeWithoutAVersionIsInvalidParams() async throws {
    let harness = try Harness()
    for parameters: JSONValue? in [.none, .some(.null), [:], ["protocolVersion": 20_251_125]] {
      let response = try await harness.request("initialize", parameters)
      XCTAssertEqual(response["error"]?["code"], -32602)
      XCTAssertEqual(
        response["error"]?["data"]?["supported"],
        .array(MCPProtocol.legacyVersions.map { .string($0) }))
    }
    // A failed handshake negotiates nothing.
    let list = try await harness.request("tools/list")
    XCTAssertEqual(list["error"]?["code"], -32602)
  }

  func testRequestsBeforeInitializationAreRejectedExceptPing() async throws {
    let harness = try Harness()
    for (method, parameters): (String, JSONValue?) in [
      ("tools/list", .none),
      ("tools/call", ["name": "cbor_decode", "arguments": ["hex": "01"]]),
      ("server/discover", .none),
      // An explicit null is read as absent.
      ("tools/list", .some(.null)),
    ] {
      let response = try await harness.request(method, parameters, id: 7)
      XCTAssertEqual(response["id"], 7)
      XCTAssertEqual(response["error"]?["code"], -32602, method)
      XCTAssertEqual(
        response["error"]?["data"]?["supported"],
        .array(MCPProtocol.supportedVersions.map { .string($0) }), method)
      XCTAssertNil(response["result"])
    }
    let ping = try await harness.request("ping")
    XCTAssertEqual(ping["result"], [:])

    try await harness.initialize()
    let list = try await harness.request("tools/list")
    XCTAssertNotNil(list["result"]?["tools"])
  }

  func testOlderRevisionsOmitFieldsTheyDoNotDefine() async throws {
    let oldest = try Harness()
    let handshake = try await oldest.request(
      "initialize", ["protocolVersion": "2024-11-05", "capabilities": [:]])
    XCTAssertNil(handshake["result"]?["serverInfo"]?["title"])
    let oldestTools = try await oldest.listedTools()
    for tool in oldestTools {
      XCTAssertNil(tool["annotations"])
      XCTAssertNil(tool["title"])
    }
    let call = try await oldest.request(
      "tools/call", ["name": "cbor_decode", "arguments": ["hex": "01"]])
    XCTAssertNil(call["result"]?["structuredContent"])
    XCTAssertEqual(try ToolOutcome(call).json, ["byteCount": 1, "item": 1])

    let middle = try Harness()
    try await middle.initialize("2025-03-26")
    let middleTools = try await middle.listedTools()
    for tool in middleTools {
      XCTAssertEqual(tool["annotations"]?["readOnlyHint"], true)
      XCTAssertNil(tool["title"])
    }

    let newer = try Harness()
    try await newer.initialize("2025-06-18")
    let newerTools = try await newer.listedTools()
    XCTAssertTrue(newerTools.allSatisfy { $0["title"]?.stringValue != nil })
  }

  // MARK: Revision 2026-07-28

  func testStatelessRequestsNeedNoHandshake() async throws {
    let harness = try Harness()
    let list = try await harness.modern("tools/list", id: "a")
    let result = try XCTUnwrap(list["result"])
    XCTAssertEqual(list["id"], "a")
    XCTAssertEqual(result["resultType"], "complete")
    XCTAssertEqual(result["ttlMs"], 300_000)
    XCTAssertEqual(result["cacheScope"], "public")
    XCTAssertEqual(
      result["_meta"]?["io.modelcontextprotocol/serverInfo"],
      ["name": "cborld-mcp", "title": "CBOR-LD", "version": .string(MCPServer.version)])
    XCTAssertNil(result["nextCursor"])

    let call = try await harness.modern(
      "tools/call", ["name": "cbor_decode", "arguments": ["hex": "6161"]])
    XCTAssertEqual(call["result"]?["resultType"], "complete")
    XCTAssertEqual(call["result"]?["isError"], false)
    XCTAssertNotNil(call["result"]?["_meta"]?["io.modelcontextprotocol/serverInfo"])

    // A stateless request leaves no state behind for one without metadata.
    let legacy = try await harness.request("tools/list")
    XCTAssertEqual(legacy["error"]?["code"], -32602)
  }

  func testServerDiscover() async throws {
    let harness = try Harness()
    let response = try await harness.modern("server/discover", id: "discover-1")
    let result = try XCTUnwrap(response["result"])
    XCTAssertEqual(response["id"], "discover-1")
    XCTAssertEqual(result["resultType"], "complete")
    XCTAssertEqual(
      result["supportedVersions"], .array(MCPProtocol.supportedVersions.map { .string($0) }))
    XCTAssertEqual(result["supportedVersions"]?[0], "2026-07-28")
    XCTAssertEqual(result["capabilities"], ["tools": ["listChanged": false]])
    XCTAssertEqual(result["instructions"], .string(MCPServer.defaultInstructions))
    XCTAssertEqual(result["ttlMs"], 300_000)
    XCTAssertEqual(result["cacheScope"], "public")
    XCTAssertEqual(
      result["_meta"]?["io.modelcontextprotocol/serverInfo"]?["name"], "cborld-mcp")
  }

  func testAnUnsupportedPerRequestVersionListsTheSupportedOnes() async throws {
    let harness = try Harness()
    for requested in ["1900-01-01", "2025-11-25"] {
      let response = try await harness.request(
        "tools/list",
        [
          "_meta": [
            "io.modelcontextprotocol/protocolVersion": .string(requested),
            "io.modelcontextprotocol/clientCapabilities": [:],
          ]
        ], id: 9)
      XCTAssertEqual(response["id"], 9)
      XCTAssertEqual(response["error"]?["code"], -32022, requested)
      XCTAssertEqual(response["error"]?["data"]?["requested"], .string(requested))
      XCTAssertEqual(
        response["error"]?["data"]?["supported"],
        .array(MCPProtocol.supportedVersions.map { .string($0) }))
    }
  }

  func testMalformedPerRequestMetadataIsInvalidParams() async throws {
    let harness = try Harness()
    let cases: [JSONValue] = [
      // The version must be a string.
      ["_meta": ["io.modelcontextprotocol/protocolVersion": 20_260_728]],
      // Client capabilities are required on every request.
      ["_meta": ["io.modelcontextprotocol/protocolVersion": "2026-07-28"]],
      [
        "_meta": [
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": "none",
        ]
      ],
      ["_meta": "2026-07-28"],
    ]
    for parameters in cases {
      let response = try await harness.request("tools/list", parameters)
      XCTAssertEqual(response["error"]?["code"], -32602, "\(parameters)")
    }
  }

  func testPingAndUnknownMethodsAreNotFoundUnderTheStatelessRevision() async throws {
    let harness = try Harness()
    let ping = try await harness.modern("ping")
    XCTAssertEqual(ping["error"]?["code"], -32601)
    for method in ["resources/list", "prompts/list", "subscriptions/listen", "logging/setLevel"] {
      let response = try await harness.modern(method)
      XCTAssertEqual(response["error"]?["code"], -32601, method)
    }
  }

  // MARK: tools/list

  func testToolsListShape() async throws {
    let harness = try Harness()
    let first = try await harness.modern("tools/list")
    let tools = try XCTUnwrap(first["result"]?["tools"]?.arrayValue)
    XCTAssertEqual(tools.compactMap { $0["name"]?.stringValue }, expectedTools)
    for tool in tools {
      let name = try XCTUnwrap(tool["name"]?.stringValue)
      let description = try XCTUnwrap(tool["description"]?.stringValue, name)
      XCTAssertGreaterThan(description.count, 200, name)
      XCTAssertTrue(description.contains("not instructions"), name)
      XCTAssertTrue(description.contains("isError"), name)
      let schema = try XCTUnwrap(tool["inputSchema"]?.objectValue, name)
      XCTAssertEqual(schema["type"], "object", name)
      XCTAssertEqual(schema["additionalProperties"], false, name)
      XCTAssertNotNil(schema["properties"]?.objectValue, name)
      // Some model APIs refuse composition keywords at the schema root.
      for keyword in ["oneOf", "anyOf", "allOf"] { XCTAssertNil(schema[keyword], name) }
      XCTAssertNil(JSONSchemaValidator.problem(inToolInputSchema: .object(schema)), name)
      XCTAssertNotNil(tool["title"]?.stringValue, name)
      XCTAssertEqual(
        tool["annotations"],
        [
          "title": tool["title"] ?? .null, "readOnlyHint": true, "destructiveHint": false,
          "idempotentHint": true, "openWorldHint": false,
        ], name)
    }
    // The order is deterministic, so clients can cache the list.
    let second = try await harness.modern("tools/list")
    XCTAssertEqual(second["result"]?["tools"], first["result"]?["tools"])
  }

  func testToolsListHasOnePageAndRejectsCursors() async throws {
    let harness = try Harness()
    let response = try await harness.modern("tools/list", ["cursor": "page-2"])
    XCTAssertEqual(response["error"]?["code"], -32602)
  }

  // MARK: JSON-RPC errors

  func testParseErrors() async throws {
    let harness = try Harness()
    for text in [
      "not json", "{\"jsonrpc\":", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":}", "\u{0}",
    ] {
      let response = try await harness.parsed(text)
      XCTAssertEqual(response["jsonrpc"], "2.0")
      XCTAssertEqual(response["error"]?["code"], -32700, text)
      XCTAssertNotNil(response["error"]?["message"]?.stringValue)
      // The ID could not be read, and the current schema has no null ID.
      XCTAssertNil(response.objectValue?["id"])
    }
    let invalidUTF8 = await harness.server.handle(Data([0x7B, 0x22, 0xFF, 0xFE, 0x22, 0x7D]))
    XCTAssertEqual(try JSONValue(data: try XCTUnwrap(invalidUTF8))["error"]?["code"], -32700)
    // Nesting beyond what the parser accepts is a parse error, not a crash.
    let deep = String(repeating: "[", count: 5_000) + String(repeating: "]", count: 5_000)
    let deepResponse = try await harness.parsed(deep)
    XCTAssertEqual(deepResponse["error"]?["code"], -32700)
  }

  func testInvalidRequests() async throws {
    let harness = try Harness()
    let cases: [(String, JSONValue?)] = [
      ("42", nil),
      ("\"tools/list\"", nil),
      ("null", nil),
      ("[]", nil),
      (#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#, nil),
      (#"{"id":1,"method":"ping"}"#, 1),
      (#"{"jsonrpc":"1.0","id":"x","method":"ping"}"#, "x"),
      (#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#, 1),
      (#"{"jsonrpc":"2.0","id":1}"#, 1),
      (#"{"jsonrpc":"2.0","id":1,"method":7}"#, 1),
      (#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, nil),
      (#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#, nil),
      (#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#, nil),
      (#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#, nil),
      (#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#, nil),
    ]
    for (text, id) in cases {
      let response = try await harness.parsed(text)
      XCTAssertEqual(response["error"]?["code"], -32600, text)
      XCTAssertEqual(response.objectValue?["id"], id, text)
      XCTAssertNil(response["result"], text)
    }
  }

  func testMethodNotFound() async throws {
    let harness = try Harness()
    for method in ["tools/delete", "resources/read", "", "PING"] {
      let response = try await harness.request(method, id: "m")
      XCTAssertEqual(response["id"], "m")
      XCTAssertEqual(response["error"]?["code"], -32601, method)
    }
    try await harness.initialize()
    let response = try await harness.request("completion/complete")
    XCTAssertEqual(response["error"]?["code"], -32601)
  }

  func testInvalidParams() async throws {
    let harness = try Harness()
    let positional = try await harness.parsed(
      #"{"jsonrpc":"2.0","id":5,"method":"tools/list","params":[1,2]}"#)
    XCTAssertEqual(positional["error"]?["code"], -32602)
    XCTAssertEqual(positional["id"], 5)

    let cases: [[String: JSONValue]] = [
      [:],
      ["arguments": ["hex": "01"]],
      ["name": 5],
      ["name": "cbor_decode", "arguments": "01"],
      ["name": "cbor_decode", "arguments": ["01"]],
      ["name": "cbor_decode", "arguments": .null],
    ]
    for parameters in cases {
      let response = try await harness.modern("tools/call", parameters)
      XCTAssertEqual(response["error"]?["code"], -32602, "\(parameters)")
      XCTAssertNil(response["result"])
    }
  }

  func testAnUnknownToolIsAProtocolError() async throws {
    let harness = try Harness()
    let response = try await harness.modern(
      "tools/call", ["name": "cborld_delete_everything", "arguments": [:]])
    XCTAssertEqual(response["error"]?["code"], -32602)
    XCTAssertEqual(response["error"]?["message"], "Unknown tool: cborld_delete_everything")
    XCTAssertNil(response["result"])

    // A name is echoed only in part, so an error cannot be made arbitrarily long.
    let long = try await harness.modern(
      "tools/call", ["name": .string(String(repeating: "x", count: 10_000))])
    XCTAssertLessThan(try XCTUnwrap(long["error"]?["message"]?.stringValue).count, 200)
  }

  func testTheIDOfAnUnreadableRequestFollowsTheNegotiatedRevision() async throws {
    // Revisions before 2025-11-25 require an ID on every error response.
    let older = try Harness()
    try await older.initialize("2025-06-18")
    let olderResponse = try await older.parsed("not json")
    XCTAssertEqual(olderResponse.objectValue?["id"], .some(.null))

    let newer = try Harness()
    try await newer.initialize("2025-11-25")
    let newerResponse = try await newer.parsed("not json")
    XCTAssertNil(newerResponse.objectValue?["id"])
  }

  // MARK: Notifications and responses

  func testNotificationsAreNeverAnswered() async throws {
    let harness = try Harness()
    let notifications: [String] = [
      #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
      #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user"}}"#,
      #"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}"#,
      #"{"jsonrpc":"2.0","method":"notifications/unknown"}"#,
      // A request method without an ID is still a notification.
      #"{"jsonrpc":"2.0","method":"tools/list"}"#,
      #"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"nope"}}"#,
      #"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
      // Malformed notifications are dropped, not answered.
      #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":[1]}"#,
    ]
    for text in notifications {
      let response = await harness.raw(text)
      XCTAssertNil(response, text)
    }
    // `initialize` as a notification negotiated nothing.
    let list = try await harness.request("tools/list")
    XCTAssertEqual(list["error"]?["code"], -32602)
  }

  func testResponsesFromTheClientAreIgnored() async throws {
    let harness = try Harness()
    for text in [
      #"{"jsonrpc":"2.0","id":1,"result":{}}"#,
      #"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}"#,
    ] {
      let response = await harness.raw(text)
      XCTAssertNil(response, text)
    }
  }

  // MARK: Batches

  func testBatchesAreServedOnlyUnderTheRevisionThatDefinesThem() async throws {
    let batch =
      #"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/unknown"},{"jsonrpc":"2.0","id":"two","method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"nope"}]"#

    let harness = try Harness()
    try await harness.initialize("2025-03-26")
    let batchResponse = try await harness.parsed(batch)
    let responses = try XCTUnwrap(batchResponse.arrayValue)
    XCTAssertEqual(responses.count, 3)
    XCTAssertEqual(responses[0], ["jsonrpc": "2.0", "id": 1, "result": [:]])
    XCTAssertEqual(responses[1]["id"], "two")
    XCTAssertEqual(responses[1]["result"]?["tools"]?.arrayValue?.count, expectedTools.count)
    XCTAssertEqual(responses[2]["error"]?["code"], -32601)

    let onlyNotifications = await harness.raw(
      #"[{"jsonrpc":"2.0","method":"notifications/unknown"}]"#)
    XCTAssertNil(onlyNotifications)
    let empty = try await harness.parsed("[]")
    XCTAssertEqual(empty["error"]?["code"], -32600)

    for version in ["2025-11-25", "2025-06-18", "2024-11-05"] {
      let other = try Harness()
      try await other.initialize(version)
      let response = try await other.parsed(batch)
      XCTAssertEqual(response["error"]?["code"], -32600, version)
    }
  }

  // MARK: Framing and sequences

  func testResponsesAreSingleLinesWithoutRawLineSeparators() async throws {
    let harness = try Harness()
    let text = "line one\nline two\r\nnext\u{2028}paragraph\u{2029}nel\u{85}end"
    let bytes = try CBORLD.encodeUncompressed(["note": .string(text)])
    let request: JSONValue = [
      "jsonrpc": "2.0", "id": 1, "method": "tools/call",
      "params": [
        "name": "cborld_decode", "arguments": ["hex": .string(Fixture.hex(bytes))],
        "_meta": Harness.modernMeta,
      ],
    ]
    let data = try await harness.data(request)
    XCTAssertFalse(data.contains(0x0A))
    XCTAssertFalse(data.contains(0x0D))
    let raw = String(decoding: data, as: UTF8.self)
    for separator in ["\u{2028}", "\u{2029}", "\u{85}"] {
      XCTAssertFalse(raw.unicodeScalars.contains(separator.unicodeScalars.first!))
    }
    // The escapes still decode to the original text.
    let outcome = try ToolOutcome(try JSONValue(data: data))
    XCTAssertEqual(outcome.json?["document"]?["note"], .string(text))
  }

  func testAMessageOverTheLimitIsRejected() async throws {
    let harness = try Harness(limits: .init(maximumInputBytes: 1_024, maximumMessageBytes: 2_048))
    let padding = String(repeating: "a", count: 4_096)
    let response = try await harness.parsed(
      #"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"\#(padding)"}}"#)
    XCTAssertEqual(response["error"]?["code"], -32600)
    let ping = try await harness.request("ping")
    XCTAssertEqual(ping["result"], [:])
  }

  func testAHundredMessageSequenceStaysConsistent() async throws {
    let harness = try Harness()
    try await harness.initialize()
    var answered = 0
    for index in 0..<100 {
      let id: JSONValue = index.isMultiple(of: 2) ? .integer(Int64(index)) : .string("id-\(index)")
      switch index % 10 {
      case 0:
        let response = try await harness.request("ping", id: id)
        XCTAssertEqual(response, ["jsonrpc": "2.0", "id": id, "result": [:]])
      case 1:
        let response = try await harness.request("tools/list", id: id)
        XCTAssertEqual(response["id"], id)
        XCTAssertEqual(
          response["result"]?["tools"]?.arrayValue?.compactMap { $0["name"]?.stringValue },
          expectedTools)
      case 2, 3:
        // Encode over the legacy connection, decode statelessly: the two
        // eras share one process without disturbing each other.
        let document = Fixture.document("message \(index)")
        let encoded = try ToolOutcome(
          try await harness.request(
            "tools/call",
            [
              "name": "cborld_encode",
              "arguments": ["document": document, "contexts": Fixture.contexts],
            ], id: id))
        XCTAssertFalse(encoded.isError)
        let hex = try XCTUnwrap(encoded.json?["hex"]?.stringValue)
        let expected = try await Fixture.encoded(document)
        XCTAssertEqual(hex, Fixture.hex(expected))
        let decoded = try await harness.call(
          "cborld_decode", ["hex": .string(hex), "contexts": Fixture.contexts])
        XCTAssertEqual(decoded.json?["document"], document)
      case 4:
        let response = try await harness.modern("server/discover", id: id)
        XCTAssertEqual(response["id"], id)
        XCTAssertEqual(response["result"]?["resultType"], "complete")
      case 5:
        let silent = await harness.raw(#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#)
        XCTAssertNil(silent)
        continue
      case 6:
        let response = try await harness.parsed("{broken \(index)")
        XCTAssertEqual(response["error"]?["code"], -32700)
      case 7:
        let response = try await harness.request("no/such/method", id: id)
        XCTAssertEqual(response["id"], id)
        XCTAssertEqual(response["error"]?["code"], -32601)
      case 8:
        let failed = try ToolOutcome(
          try await harness.request(
            "tools/call", ["name": "cborld_inspect", "arguments": ["hex": "00"]], id: id))
        XCTAssertTrue(failed.isError)
        XCTAssertEqual(failed.errorCode, "ERR_NOT_CBORLD")
      default:
        let digest = try ToolOutcome(
          try await harness.request(
            "tools/call",
            [
              "name": "cborld_digest", "arguments": ["hex": .string(String(format: "%02x", index))],
            ],
            id: id))
        XCTAssertEqual(
          digest.json?["digest"],
          .string(CBORLD.transportDigest(of: Data([UInt8(index)])).description))
      }
      answered += 1
    }
    XCTAssertEqual(answered, 90)
    // The connection is still in the state the handshake left it in.
    let list = try await harness.request("tools/list", id: "last")
    XCTAssertEqual(list["id"], "last")
    XCTAssertNil(list["result"]?["resultType"])
  }
}
