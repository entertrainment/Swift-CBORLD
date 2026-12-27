import CBORLD
import Foundation

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

/// Read-only file access confined to an allow-list of directories.
///
/// A path is readable only when, after every symbolic link and `..` in it is
/// resolved, it names a regular file inside one of the allowed directories.
/// With no allowed directories, which is the default, nothing is readable.
///
/// The check resolves the path and then opens the resolved name without
/// following a final symbolic link. A process that can rename directories
/// inside an allowed directory between those two steps could still redirect
/// the read, so allow only directories whose contents you trust not to change
/// underneath the server.
public struct MCPFileAccess: Sendable, Hashable {
  /// The allowed directories, with symbolic links resolved.
  public let allowedDirectories: [String]

  /// No file access.
  public static let none = Self(resolvedDirectories: [])

  /// Allows the given directories. Each must exist and be a directory; a
  /// relative path is taken from the current directory. Throws
  /// ``MCPToolError`` otherwise.
  public init(allowedDirectories: [String]) throws {
    var resolved: [String] = []
    for directory in allowedDirectories {
      guard let real = Self.realPath(directory) else {
        throw MCPToolError(
          code: MCPToolError.fileNotReadableCode,
          message: "The allowed directory \(directory) does not exist.")
      }
      var status = stat()
      guard stat(real, &status) == 0, status.st_mode & fileTypeMask == directoryType else {
        throw MCPToolError(
          code: MCPToolError.fileNotReadableCode,
          message: "The allowed path \(directory) is not a directory.")
      }
      if !resolved.contains(real) { resolved.append(real) }
    }
    self.init(resolvedDirectories: resolved)
  }

  private init(resolvedDirectories: [String]) {
    allowedDirectories = resolvedDirectories
  }

  /// Whether any directory is allowed.
  public var isEnabled: Bool { !allowedDirectories.isEmpty }

  /// Reads the regular file at the absolute `path`, at most `maximumBytes`
  /// long.
  ///
  /// Throws ``MCPToolError`` with ``MCPToolError/fileAccessDeniedCode`` when
  /// file access is off, the path is relative, or the path does not resolve
  /// to something inside an allowed directory. A path that does not exist is
  /// reported the same way, so a caller cannot probe for files outside the
  /// allowed directories.
  public func read(_ path: String, maximumBytes: Int) throws -> Data {
    guard isEnabled else {
      throw MCPToolError(
        code: MCPToolError.fileAccessDeniedCode,
        message:
          "File access is off: the server was started without --allow-dir. Pass the bytes as hex or base64 instead."
      )
    }
    guard path.hasPrefix("/"), !path.utf8.contains(0) else {
      throw MCPToolError(
        code: MCPToolError.fileAccessDeniedCode,
        message: "path must be an absolute path.")
    }
    guard let real = Self.realPath(path), contains(real) else {
      throw MCPToolError(
        code: MCPToolError.fileAccessDeniedCode,
        message:
          "The path does not name an existing file inside a directory the server may read. Pass the bytes as hex or base64 instead."
      )
    }

    // O_NOFOLLOW: `real` has no symbolic links, so one appearing now means
    // the file was replaced after the check. O_NONBLOCK keeps a FIFO from
    // blocking the open; the file type is checked before any read.
    let descriptor = open(real, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard descriptor >= 0 else {
      throw MCPToolError(
        code: MCPToolError.fileNotReadableCode,
        message: "The file cannot be opened for reading.")
    }
    defer { close(descriptor) }
    var status = stat()
    guard fstat(descriptor, &status) == 0, status.st_mode & fileTypeMask == regularFileType else {
      throw MCPToolError(
        code: MCPToolError.fileNotReadableCode,
        message: "The path names a directory or a special file, not a regular file.")
    }
    guard Int64(status.st_size) <= Int64(maximumBytes) else {
      throw MCPToolError.resourceLimit(
        "The file is \(status.st_size) bytes; the server accepts at most \(maximumBytes) bytes per input."
      )
    }

    // Read one byte past the limit so a file that grew after `fstat` is
    // still rejected instead of silently cut.
    let (capacity, overflow) = maximumBytes.addingReportingOverflow(1)
    let target = overflow ? Int.max : capacity
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while data.count < target {
      let wanted = min(buffer.count, target - data.count)
      let count = buffer.withUnsafeMutableBytes { systemRead(descriptor, $0.baseAddress, wanted) }
      if count == 0 { break }
      if count < 0 {
        if errno == EINTR { continue }
        throw MCPToolError(
          code: MCPToolError.fileNotReadableCode,
          message: "The file could not be read.")
      }
      data.append(contentsOf: buffer[0..<count])
    }
    guard data.count <= maximumBytes else {
      throw MCPToolError.resourceLimit(
        "The file is larger than the server's input limit of \(maximumBytes) bytes.")
    }
    return data
  }

  /// Whether a resolved path is an allowed directory or lies inside one.
  private func contains(_ real: String) -> Bool {
    allowedDirectories.contains { directory in
      if directory == "/" { return true }
      return real == directory || real.hasPrefix(directory + "/")
    }
  }

  /// The canonical absolute path with every symbolic link, `.`, and `..`
  /// resolved, or `nil` when the path does not exist.
  private static func realPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(cString: resolved)
  }
}

// The POSIX file-type bits of `st_mode`, spelled out because the C macros
// are not imported the same way on every platform.
private let fileTypeMask: mode_t = 0o170000
private let directoryType: mode_t = 0o040000
private let regularFileType: mode_t = 0o100000

/// `read(2)`, named apart from ``MCPFileAccess/read(_:maximumBytes:)``.
private func systemRead(
  _ descriptor: Int32, _ buffer: UnsafeMutableRawPointer?, _ count: Int
) -> Int {
  read(descriptor, buffer, count)
}
