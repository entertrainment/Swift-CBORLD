import CBORLD
import Foundation

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

/// Splits a byte stream into newline-delimited messages without ever holding
/// more than one bounded line in memory.
struct MCPLineFramer {
  enum Line: Equatable {
    /// One message, without its line terminator.
    case message(Data)
    /// A line longer than the limit, dropped unread; the value is its length.
    case oversize(Int)
  }

  let maximumLineBytes: Int
  private var buffer = Data()
  /// The length so far of an oversize line that is being skipped.
  private var skipped: Int?

  init(maximumLineBytes: Int) {
    self.maximumLineBytes = maximumLineBytes
  }

  /// Adds bytes and returns every line they complete.
  mutating func append(_ chunk: Data) -> [Line] {
    var lines: [Line] = []
    var start = chunk.startIndex
    while let newline = chunk[start...].firstIndex(of: 0x0A) {
      take(chunk[start..<newline])
      lines.append(finishLine())
      start = chunk.index(after: newline)
    }
    take(chunk[start...])
    return lines
  }

  /// The final line when the stream ends without a newline.
  mutating func finish() -> Line? {
    guard skipped != nil || !buffer.isEmpty else { return nil }
    return finishLine()
  }

  private mutating func take(_ bytes: Data) {
    if let count = skipped {
      skipped = count + bytes.count
      return
    }
    buffer.append(bytes)
    if buffer.count > maximumLineBytes {
      skipped = buffer.count
      buffer.removeAll(keepingCapacity: false)
    }
  }

  private mutating func finishLine() -> Line {
    if let count = skipped {
      skipped = nil
      return .oversize(count)
    }
    var line = buffer
    buffer = Data()
    if line.last == 0x0D { line.removeLast() }
    return .message(line)
  }
}

/// The stdio transport: newline-delimited JSON-RPC over the standard streams.
///
/// The server reads one message per line from standard input and writes one
/// response per line to standard output. Standard output carries nothing
/// else; diagnostics go to standard error. The loop ends when standard input
/// reaches end of file, which is how a client shuts the server down.
///
/// Messages are handled one at a time, in the order they arrive.
public enum MCPStdio {
  /// Serves `server` on the process's standard streams until end of input.
  public static func run(_ server: MCPServer) async {
    // A client that closes its end must end the loop, not kill the process
    // with a signal in the middle of a write.
    signal(SIGPIPE, SIG_IGN)
    await serve(
      server,
      read: { readChunk(STDIN_FILENO) },
      write: { writeAll(STDOUT_FILENO, $0) })
  }

  /// Serves `server` over any byte stream that uses the stdio framing.
  ///
  /// `read` returns the next bytes, or `nil` at end of stream. `write`
  /// receives one complete line, including its newline, and returns whether
  /// the peer is still there.
  public static func serve(
    _ server: MCPServer,
    read: @Sendable () -> Data?,
    write: @Sendable (Data) -> Bool
  ) async {
    var framer = MCPLineFramer(maximumLineBytes: server.configuration.limits.maximumMessageBytes)

    func process(_ line: MCPLineFramer.Line) async -> Bool {
      let response: Data?
      switch line {
      case .oversize(let count):
        response = await server.rejectOversizeMessage(byteCount: count)
      case .message(let data):
        // Blank lines carry no message.
        guard data.contains(where: { $0 != 0x20 && $0 != 0x09 && $0 != 0x0D }) else {
          return true
        }
        response = await server.handle(data)
      }
      guard var response else { return true }
      response.append(0x0A)
      return write(response)
    }

    while let chunk = read() {
      for line in framer.append(chunk) {
        guard await process(line) else { return }
      }
    }
    if let line = framer.finish() { _ = await process(line) }
  }

  /// Up to 64 KiB from a descriptor, or `nil` at end of file or on error.
  private static func readChunk(_ descriptor: Int32) -> Data? {
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while true {
      let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
      if count > 0 { return Data(buffer[0..<count]) }
      if count < 0, errno == EINTR { continue }
      return nil
    }
  }

  /// Writes all of `data`, returning `false` when the descriptor is closed.
  private static func writeAll(_ descriptor: Int32, _ data: Data) -> Bool {
    data.withUnsafeBytes { bytes in
      var offset = 0
      while offset < bytes.count {
        let count = write(descriptor, bytes.baseAddress.map { $0 + offset }, bytes.count - offset)
        if count < 0 {
          if errno == EINTR { continue }
          return false
        }
        offset += count
      }
      return true
    }
  }

  static func writeStandardError(_ text: String) {
    _ = writeAll(STDERR_FILENO, Data((text.hasSuffix("\n") ? text : text + "\n").utf8))
  }
}

/// The `cborld-mcp` command: an MCP server for CBOR-LD on standard input and
/// output.
///
/// To add tools from another module, pass them to ``run(_:tools:)`` from the
/// executable's `main.swift`:
///
/// ```swift
/// exit(await MCPCommandLine.run(arguments, tools: CBORLDTools.all + MyModule.tools))
/// ```
public enum MCPCommandLine {
  /// What the command line asks for.
  struct Options: Equatable {
    var allowedDirectories: [String] = []
    var maximumInputBytes: Int?
    var maximumOutputBytes: Int?
    var maximumMessageBytes: Int?
    var showHelp = false
    var showVersion = false
  }

  /// A command-line mistake, reported with usage guidance and exit status 2.
  struct UsageError: Error, Equatable {
    let message: String
  }

  static let usage = """
    Usage: cborld-mcp [options]

    Serves CBOR-LD tools to an MCP client over standard input and output:
    newline-delimited JSON-RPC 2.0, MCP protocol versions \(MCPProtocol.supportedVersions.joined(separator: ", ")).
    Standard output carries only protocol messages; diagnostics go to standard
    error. The server exits when standard input closes.

    Every tool is read-only and offline. JSON-LD contexts are taken only from
    tool arguments; nothing is fetched from the network.

    Options:
      --allow-dir DIR            Let tools read files inside DIR; repeatable.
                                 Without it no file can be read, and inputs
                                 must be passed as hex or base64.
      --max-input-bytes N        Largest input a tool accepts (default 1048576)
      --max-output-bytes N       Largest tool result, in bytes of text; longer
                                 output is cut and marked truncated
                                 (default 262144, minimum \(MCPLimits.minimumOutputBytes))
      --max-message-bytes N      Largest protocol message (default: four times
                                 the input limit plus 65536)
      --version                  Print the version
      -h, --help                 Print this help

    """

  /// Runs the server with `arguments` (without the program name) and returns
  /// the exit status: 0 after a clean shutdown, 2 for a usage error.
  public static func run(
    _ arguments: [String],
    tools: [any MCPTool] = CBORLDTools.all
  ) async -> Int32 {
    let options: Options
    do {
      options = try parse(arguments)
    } catch {
      MCPStdio.writeStandardError("error: \(error.message)\nRun 'cborld-mcp --help' for usage.")
      return 2
    }
    // Help and version are for a person at a terminal, not for a client; the
    // server has not started, so standard output is not yet a protocol stream.
    if options.showHelp {
      print(usage, terminator: "")
      return 0
    }
    if options.showVersion {
      print("cborld-mcp \(MCPServer.version)")
      return 0
    }

    let server: MCPServer
    do {
      server = try makeServer(options, tools: tools)
    } catch let error as MCPToolError {
      MCPStdio.writeStandardError("error: \(error.message)")
      return 2
    } catch {
      MCPStdio.writeStandardError("error: \(error)")
      return 2
    }
    let configuration = server.configuration
    MCPStdio.writeStandardError(
      "cborld-mcp \(configuration.version): \(server.tools.count) tools on stdio; file access: "
        + (configuration.files.isEnabled
          ? configuration.files.allowedDirectories.joined(separator: ", ") : "off")
        + "; input limit \(configuration.limits.maximumInputBytes) bytes, output limit \(configuration.limits.maximumOutputBytes) bytes."
    )
    await MCPStdio.run(server)
    return 0
  }

  /// The server the options describe, logging to standard error.
  static func makeServer(_ options: Options, tools: [any MCPTool]) throws -> MCPServer {
    let defaults = MCPLimits()
    let limits = MCPLimits(
      maximumInputBytes: options.maximumInputBytes ?? defaults.maximumInputBytes,
      maximumOutputBytes: options.maximumOutputBytes ?? defaults.maximumOutputBytes,
      maximumMessageBytes: options.maximumMessageBytes)
    return try MCPServer(
      tools: tools,
      configuration: .init(
        limits: limits,
        files: try MCPFileAccess(allowedDirectories: options.allowedDirectories),
        log: { MCPStdio.writeStandardError("cborld-mcp: \($0)") }))
  }

  /// Parses `--name value` and `--name=value` options.
  static func parse(_ arguments: [String]) throws(UsageError) -> Options {
    var options = Options()
    var index = 0
    while index < arguments.count {
      let argument = arguments[index]
      index += 1
      if argument == "-h" || argument == "--help" {
        options.showHelp = true
        continue
      }
      if argument == "--version" {
        options.showVersion = true
        continue
      }
      guard argument.hasPrefix("--") else {
        throw UsageError(message: "Unexpected argument \(argument).")
      }
      var name = String(argument.dropFirst(2))
      var value: String?
      if let equals = name.firstIndex(of: "=") {
        value = String(name[name.index(after: equals)...])
        name = String(name[..<equals])
      }
      guard
        ["allow-dir", "max-input-bytes", "max-output-bytes", "max-message-bytes"]
          .contains(name)
      else {
        throw UsageError(message: "Unknown option --\(name).")
      }
      if value == nil {
        guard index < arguments.count else {
          throw UsageError(message: "Option --\(name) requires a value.")
        }
        value = arguments[index]
        index += 1
      }
      let text = value ?? ""
      if name == "allow-dir" {
        guard !text.isEmpty else {
          throw UsageError(message: "Option --allow-dir requires a directory.")
        }
        options.allowedDirectories.append(text)
        continue
      }
      guard let count = Int(text), count >= 0 else {
        throw UsageError(message: "--\(name) expects a non-negative integer, not \(text).")
      }
      switch name {
      case "max-input-bytes": options.maximumInputBytes = count
      case "max-output-bytes":
        guard count >= MCPLimits.minimumOutputBytes else {
          throw UsageError(
            message: "--max-output-bytes must be at least \(MCPLimits.minimumOutputBytes).")
        }
        options.maximumOutputBytes = count
      default: options.maximumMessageBytes = count
      }
    }
    return options
  }
}
