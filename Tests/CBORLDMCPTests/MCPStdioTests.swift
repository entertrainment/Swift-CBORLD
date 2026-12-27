import CBORLD
import Foundation
import XCTest

@testable import CBORLDMCP

final class MCPStdioTests: XCTestCase {
  // MARK: Framing

  func testTheFramerSplitsLinesAcrossChunks() {
    var framer = MCPLineFramer(maximumLineBytes: 64)
    XCTAssertEqual(framer.append(Data("{\"a\"".utf8)), [])
    XCTAssertEqual(
      framer.append(Data(":1}\n{\"b\":2}\r\n\n{\"c\"".utf8)),
      [
        .message(Data("{\"a\":1}".utf8)), .message(Data("{\"b\":2}".utf8)), .message(Data()),
      ])
    XCTAssertEqual(framer.append(Data()), [])
    XCTAssertEqual(framer.append(Data(":3}".utf8)), [])
    XCTAssertEqual(framer.finish(), .message(Data("{\"c\":3}".utf8)))
    XCTAssertNil(framer.finish())
  }

  func testTheFramerDropsAnOversizeLineAndRecovers() {
    var framer = MCPLineFramer(maximumLineBytes: 8)
    // The long line arrives in pieces and is never held in full.
    XCTAssertEqual(framer.append(Data("0123456".utf8)), [])
    XCTAssertEqual(framer.append(Data("789".utf8)), [])
    XCTAssertEqual(framer.append(Data(repeating: 0x61, count: 1_000)), [])
    XCTAssertEqual(
      framer.append(Data("x\nok\n12345678\n123456789\n".utf8)),
      [
        .oversize(1_011), .message(Data("ok".utf8)), .message(Data("12345678".utf8)),
        .oversize(9),
      ])
    XCTAssertEqual(framer.append(Data(repeating: 0x62, count: 20)), [])
    XCTAssertEqual(framer.finish(), .oversize(20))
    XCTAssertNil(framer.finish())
  }

  // MARK: The serving loop

  /// Canned input and collected output for ``MCPStdio/serve(_:read:write:)``.
  private final class Pipe: @unchecked Sendable {
    private let lock = NSLock()
    private var chunks: [Data]
    private var written: [Data] = []
    private var writesAccepted: Int

    init(_ chunks: [Data], writesAccepted: Int = .max) {
      self.chunks = chunks
      self.writesAccepted = writesAccepted
    }

    func read() -> Data? {
      lock.withLock { chunks.isEmpty ? nil : chunks.removeFirst() }
    }

    func write(_ data: Data) -> Bool {
      lock.withLock {
        guard writesAccepted > 0 else { return false }
        writesAccepted -= 1
        written.append(data)
        return true
      }
    }

    var output: [Data] { lock.withLock { written } }
    var unread: Int { lock.withLock { chunks.count } }
  }

  func testTheLoopAnswersRequestsInOrderAndWritesOnlyMessages() async throws {
    let server = try MCPServer(
      configuration: .init(limits: .init(maximumInputBytes: 64, maximumMessageBytes: 1_024)))
    let input =
      #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}"#
      + "\n"
      + #"{"jsonrpc":"2.0","method":"notifications/initialized"}"# + "\r\n"
      + "\n   \n"
      + #"{"jsonrpc":"2.0","id":2,"method":"ping"}"# + "\n"
      + "this is not json\n"
      + #"{"jsonrpc":"2.0","id":3,"method":"ping","params":{"pad":""#
      + String(repeating: "p", count: 2_000) + "\"}}\n"
      + #"{"jsonrpc":"2.0","id":"last","method":"tools/call","params":{"name":"cbor_decode","arguments":{"hex":"01"}}}"#
    // Deliver in uneven pieces, with the final line unterminated.
    let bytes = Data(input.utf8)
    var chunks: [Data] = []
    var offset = 0
    var size = 1
    while offset < bytes.count {
      let end = min(bytes.count, offset + size)
      chunks.append(bytes.subdata(in: offset..<end))
      offset = end
      size = size % 97 + 13
    }
    let pipe = Pipe(chunks)
    await MCPStdio.serve(server, read: pipe.read, write: pipe.write)

    let lines = pipe.output
    XCTAssertEqual(lines.count, 5)
    for line in lines {
      // Exactly one newline, at the end, and valid JSON before it.
      XCTAssertEqual(line.last, 0x0A)
      XCTAssertEqual(line.filter { $0 == 0x0A }.count, 1)
      XCTAssertEqual(try JSONValue(data: line.dropLast())["jsonrpc"], "2.0")
    }
    let responses = try lines.map { try JSONValue(data: $0.dropLast()) }
    XCTAssertEqual(responses[0]["id"], 1)
    XCTAssertEqual(responses[0]["result"]?["protocolVersion"], "2025-11-25")
    XCTAssertEqual(responses[1], ["jsonrpc": "2.0", "id": 2, "result": [:]])
    XCTAssertEqual(responses[2]["error"]?["code"], -32700)
    // The oversize line was dropped unread and answered as an invalid request.
    XCTAssertEqual(responses[3]["error"]?["code"], -32600)
    XCTAssertEqual(responses[4]["id"], "last")
    XCTAssertEqual(try ToolOutcome(responses[4]).json, ["byteCount": 1, "item": 1])
  }

  func testTheLoopStopsWhenThePeerIsGone() async throws {
    let server = try MCPServer()
    let ping = Data((#"{"jsonrpc":"2.0","id":1,"method":"ping"}"# + "\n").utf8)
    let pipe = Pipe([ping, ping, ping, ping], writesAccepted: 2)
    await MCPStdio.serve(server, read: pipe.read, write: pipe.write)
    XCTAssertEqual(pipe.output.count, 2)
    // The third write failed, so the fourth message was never read.
    XCTAssertEqual(pipe.unread, 1)
  }

  // MARK: Command line

  func testCommandLineOptions() throws {
    XCTAssertEqual(try MCPCommandLine.parse([]), MCPCommandLine.Options())
    var expected = MCPCommandLine.Options()
    expected.allowedDirectories = ["/a", "/b c", "rel"]
    expected.maximumInputBytes = 4_096
    expected.maximumOutputBytes = 2_048
    expected.maximumMessageBytes = 65_536
    XCTAssertEqual(
      try MCPCommandLine.parse([
        "--allow-dir", "/a", "--allow-dir=/b c", "--max-input-bytes", "4096",
        "--max-output-bytes=2048", "--allow-dir", "rel", "--max-message-bytes", "65536",
      ]), expected)
    XCTAssertTrue(try MCPCommandLine.parse(["--help"]).showHelp)
    XCTAssertTrue(try MCPCommandLine.parse(["-h"]).showHelp)
    XCTAssertTrue(try MCPCommandLine.parse(["--version"]).showVersion)

    let mistakes: [[String]] = [
      ["serve"], ["-x"], ["--unknown"], ["--allow-dir"], ["--allow-dir="],
      ["--max-input-bytes"], ["--max-input-bytes", "many"], ["--max-input-bytes", "-1"],
      ["--max-output-bytes", "10"], ["--max-message-bytes=1.5"], ["--help=yes"],
    ]
    for arguments in mistakes {
      XCTAssertThrowsError(try MCPCommandLine.parse(arguments), "\(arguments)")
    }
  }

  func testTheCommandLineBuildsTheServerItDescribes() async throws {
    let scratch = try TemporaryDirectory()
    let allowed = try scratch.directory("data")
    var options = MCPCommandLine.Options()
    options.allowedDirectories = [allowed.path]
    options.maximumInputBytes = 2_000
    options.maximumOutputBytes = 3_000
    let server = try MCPCommandLine.makeServer(options, tools: CBORLDTools.all)
    XCTAssertEqual(server.configuration.limits.maximumInputBytes, 2_000)
    XCTAssertEqual(server.configuration.limits.maximumOutputBytes, 3_000)
    XCTAssertEqual(server.configuration.limits.maximumMessageBytes, 4 * 2_000 + 65_536)
    XCTAssertEqual(server.configuration.files.allowedDirectories.count, 1)
    XCTAssertEqual(server.tools.count, 6)

    // By default no directory is readable.
    let plain = try MCPCommandLine.makeServer(.init(), tools: CBORLDTools.all)
    XCTAssertFalse(plain.configuration.files.isEnabled)
    XCTAssertEqual(plain.configuration.limits, MCPLimits())

    options.allowedDirectories = [scratch.url.path + "/missing"]
    XCTAssertThrowsError(try MCPCommandLine.makeServer(options, tools: CBORLDTools.all))
    let status = await MCPCommandLine.run(["--allow-dir", scratch.url.path + "/missing"])
    XCTAssertEqual(status, 2)
    let usage = await MCPCommandLine.run(["--no-such-option"])
    XCTAssertEqual(usage, 2)
  }

  // MARK: The built executable

  #if os(macOS) || os(Linux)
    /// Launches `cborld-mcp` and talks to it over real pipes. Skipped when the
    /// executable is not next to the test bundle.
    func testTheExecutableSpeaksCleanJSONLines() throws {
      let executable = try Self.executable()
      let scratch = try TemporaryDirectory()
      let allowed = try scratch.directory("allowed")
      let bytes = try CBORLD.encodeUncompressed(["hello": "world"])
      try bytes.write(to: allowed.appendingPathComponent("doc.cborld"))
      try bytes.write(to: scratch.url.appendingPathComponent("outside.cborld"))

      let process = Process()
      process.executableURL = executable
      process.arguments = ["--allow-dir", allowed.path, "--max-output-bytes", "4096"]
      let input = Foundation.Pipe()
      let output = Foundation.Pipe()
      let errors = Foundation.Pipe()
      process.standardInput = input
      process.standardOutput = output
      process.standardError = errors
      try process.run()

      let meta =
        #""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#
      let messages = [
        #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}"#,
        #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        #"{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{\#(meta)}}"#,
        #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cborld_decode","arguments":{"path":"\#(allowed.path)/doc.cborld"}}}"#,
        #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cborld_decode","arguments":{"path":"\#(allowed.path)/../outside.cborld"}}}"#,
        "not json",
      ]
      input.fileHandleForWriting.write(Data((messages.joined(separator: "\n") + "\n").utf8))
      // Closing standard input is the shutdown signal.
      try input.fileHandleForWriting.close()
      let standardOutput = output.fileHandleForReading.readDataToEndOfFile()
      let standardError = errors.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      XCTAssertEqual(process.terminationStatus, 0)

      XCTAssertEqual(standardOutput.last, 0x0A)
      let lines = standardOutput.split(separator: 0x0A, omittingEmptySubsequences: false)
        .dropLast()
      XCTAssertEqual(lines.count, 6)
      let responses = try lines.map { try JSONValue(data: Data($0)) }
      for response in responses { XCTAssertEqual(response["jsonrpc"], "2.0") }
      XCTAssertEqual(responses[0]["result"]?["protocolVersion"], "2025-11-25")
      // The binary serves the six CBOR-LD tools and the three for any CBOR.
      XCTAssertEqual(responses[1]["result"]?["tools"]?.arrayValue?.count, 9)
      XCTAssertEqual(responses[2]["result"]?["supportedVersions"]?[0], "2026-07-28")
      XCTAssertEqual(
        try ToolOutcome(responses[3]).json, ["document": ["hello": "world"]])
      XCTAssertEqual(try ToolOutcome(responses[4]).errorCode, "ERR_FILE_ACCESS_DENIED")
      XCTAssertEqual(responses[5]["error"]?["code"], -32700)
      // Diagnostics went to standard error, not into the protocol stream.
      XCTAssertTrue(String(decoding: standardError, as: UTF8.self).hasPrefix("cborld-mcp "))
    }

    private static func executable() throws -> URL {
      var directory = Bundle.main.bundleURL
      #if os(macOS)
        if let bundle = Bundle.allBundles.first(where: { $0.bundlePath.hasSuffix(".xctest") }) {
          directory = bundle.bundleURL.deletingLastPathComponent()
        }
      #endif
      let url = directory.appendingPathComponent("cborld-mcp")
      guard FileManager.default.isExecutableFile(atPath: url.path) else {
        throw XCTSkip("cborld-mcp was not found at \(url.path).")
      }
      return url
    }
  #endif
}
