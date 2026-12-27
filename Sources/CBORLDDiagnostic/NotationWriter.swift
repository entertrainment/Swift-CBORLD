/// Builds diagnostic notation from a flat stream of scalars, container
/// openings, and breaks, so that neither producer needs recursion.
///
/// A definite-length container closes itself once it has received its
/// items; an indefinite-length one closes on ``close()``.
struct NotationWriter {
  enum Container {
    case array
    case map
  }

  private enum FrameKind {
    case array
    case map
    case chunks
    case tag
  }

  private struct Frame {
    var kind: FrameKind
    /// Items still expected, or `nil` for an indefinite-length container.
    /// A map counts keys and values separately.
    var remaining: UInt64?
    var written = 0
    /// Whether "[_" or similar was written, which needs a space before the
    /// first item or the closing bracket.
    var hasIndicator = false
  }

  private(set) var output = ""
  private var frames: [Frame] = []
  private var topLevelItems = 0
  /// Spaces per level when pretty-printing.
  private let indent: Int?
  /// The number of open arrays and maps.
  private var level = 0

  init(options: CBORDiagnostic.Options) {
    switch options.layout {
    case .singleLine: indent = nil
    case .pretty(let indent): self.indent = max(0, indent)
    }
  }

  private mutating func newline(level: Int) {
    output += "\n"
    if let indent { output += String(repeating: " ", count: indent * level) }
  }

  /// Writes whatever separates the next item from what came before it.
  private mutating func beginItem() {
    guard let frame = frames.last else {
      if topLevelItems > 0 { output += indent == nil ? ", " : ",\n" }
      topLevelItems += 1
      return
    }
    let first = frame.written == 0
    switch frame.kind {
    case .tag:
      break
    case .chunks:
      output += first ? " " : ", "
    case .array, .map:
      if frame.kind == .map && frame.written % 2 == 1 {
        output += ": "
      } else if indent != nil {
        if !first { output += "," }
        newline(level: level)
      } else if !first {
        output += ", "
      } else if frame.hasIndicator {
        output += " "
      }
    }
    frames[frames.count - 1].written += 1
  }

  /// Closes every enclosing tag and definite-length container that the
  /// item just written completes.
  private mutating func endItem() {
    while let frame = frames.last {
      switch frame.kind {
      case .tag:
        frames.removeLast()
        output += ")"
      case .array, .map:
        guard let remaining = frame.remaining else { return }
        if remaining > 1 {
          frames[frames.count - 1].remaining = remaining - 1
          return
        }
        closeTopFrame()
      case .chunks:
        return
      }
    }
  }

  /// Writes the closing bracket of the innermost container and pops it.
  private mutating func closeTopFrame() {
    guard let frame = frames.popLast() else { return }
    switch frame.kind {
    case .tag:
      output += ")"
    case .chunks:
      output += frame.written == 0 ? " )" : ")"
    case .array, .map:
      level -= 1
      if frame.written == 0 {
        if frame.hasIndicator { output += " " }
      } else if indent != nil {
        newline(level: level)
      }
      output += frame.kind == .array ? "]" : "}"
    }
  }

  mutating func scalar(_ text: String) {
    beginItem()
    output += text
    endItem()
  }

  /// Opens an array or map. `count` is its number of elements or entries,
  /// or `nil` when it stays open until ``close()``. `indicator` is written
  /// straight after the bracket.
  mutating func open(_ container: Container, count: UInt64?, indicator: String) {
    beginItem()
    output += container == .array ? "[" : "{"
    output += indicator
    level += 1
    var frame = Frame(kind: container == .array ? .array : .map)
    frame.hasIndicator = !indicator.isEmpty
    if let count {
      // A map receives a key and a value per entry. A count too large to
      // double could never be reached, so it only has to stay open.
      let doubled = count.multipliedReportingOverflow(by: 2)
      let entries = doubled.overflow ? UInt64.max : doubled.partialValue
      frame.remaining = container == .array ? count : entries
    }
    frames.append(frame)
    if count == 0 {
      closeTopFrame()
      endItem()
    }
  }

  /// Opens the chunk list of an indefinite-length string: `(_ `.
  mutating func openChunks() {
    beginItem()
    output += "(_"
    frames.append(Frame(kind: .chunks))
  }

  /// Opens a tag; the next item is its content.
  mutating func tag(_ number: UInt64, indicator: String) {
    beginItem()
    output += String(number)
    output += indicator
    output += "("
    frames.append(Frame(kind: .tag))
  }

  /// Closes the innermost indefinite-length container or chunk list.
  mutating func close() {
    closeTopFrame()
    endItem()
  }
}
