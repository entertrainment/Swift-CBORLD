import CBORLD
import CBORLDCDDL
import Foundation
import XCTest

/// Checks group matching against a brute-force oracle.
///
/// The validator matches arrays by tracking reachable positions and maps by
/// a pruned search. Both are meant to accept exactly the items for which
/// *some* assignment of elements or members to group entries exists. The
/// oracle here enumerates every assignment for small random groups and
/// items, and the two must agree on every case.
final class CDDLGroupOracleTests: XCTestCase {
  private struct Generator {
    var state: UInt64

    mutating func next() -> UInt64 {
      state &+= 0x9e37_79b9_7f4a_7c15
      var z = state
      z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
      z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
      return z ^ (z >> 31)
    }

    mutating func below(_ bound: Int) -> Int { Int(next() % UInt64(bound)) }

    mutating func pick<T>(_ values: [T]) -> T { values[below(values.count)] }
  }

  /// A key or value type: its CDDL text and what it accepts.
  private struct Kind {
    let text: String
    let accepts: @Sendable (CBORItem) -> Bool
  }

  private static let keyKinds: [Kind] = [
    Kind(text: "1") { $0 == 1 },
    Kind(text: "2") { $0 == 2 },
    Kind(text: "\"a\"") { $0 == "a" },
    Kind(text: "\"b\"") { $0 == "b" },
    Kind(text: "uint") { $0.unsignedValue != nil },
    Kind(text: "tstr") { $0.textValue != nil },
    Kind(text: "any") { _ in true },
  ]

  private static let valueKinds: [Kind] = [
    Kind(text: "1") { $0 == 1 },
    Kind(text: "2") { $0 == 2 },
    Kind(text: "uint") { $0.unsignedValue != nil },
    Kind(text: "tstr") { $0.textValue != nil },
    Kind(text: "any") { _ in true },
  ]

  private static let keys: [CBORItem] = [1, 2, 3, "a", "b", "c"]
  private static let values: [CBORItem] = [1, 2, 3, "x"]

  private struct Bounds {
    var minimum: Int
    var maximum: Int?

    var text: String {
      switch (minimum, maximum) {
      case (1, 1): ""
      case (0, 1): "? "
      case (0, nil): "* "
      case (1, nil): "+ "
      default: "\(minimum)*\(maximum.map(String.init) ?? "") "
      }
    }

    static func random(_ generator: inout Generator) -> Bounds {
      switch generator.below(12) {
      case 0...3: Bounds(minimum: 1, maximum: 1)
      case 4, 5: Bounds(minimum: 0, maximum: 1)
      case 6, 7: Bounds(minimum: 0, maximum: nil)
      case 8: Bounds(minimum: 1, maximum: nil)
      case 9: Bounds(minimum: 2, maximum: 3)
      case 10: Bounds(minimum: 0, maximum: 2)
      default: Bounds(minimum: 2, maximum: nil)
      }
    }
  }

  private indirect enum Group {
    case entry(Bounds, key: Kind, cut: Bool, value: Kind)
    case sequence(Bounds, [Group])
    case choice([Group])

    static func random(_ generator: inout Generator, depth: Int) -> Group {
      let roll = generator.below(10)
      if depth >= 2 || roll < 6 {
        return .entry(
          .random(&generator), key: generator.pick(CDDLGroupOracleTests.keyKinds),
          cut: generator.below(3) == 0, value: generator.pick(CDDLGroupOracleTests.valueKinds))
      }
      let count = 1 + generator.below(3)
      let parts = (0..<count).map { _ in Group.random(&generator, depth: depth + 1) }
      return roll < 8 ? .sequence(.random(&generator), parts) : .choice(parts)
    }

    var text: String {
      switch self {
      case .entry(let bounds, let key, let cut, let value):
        "\(bounds.text)\(key.text) \(cut ? "^ " : "")=> \(value.text)"
      case .sequence(let bounds, let parts):
        "\(bounds.text)(\(parts.map(\.text).joined(separator: ", ")))"
      case .choice(let parts):
        "(\(parts.map(\.text).joined(separator: " // ")))"
      }
    }
  }

  // MARK: Oracles

  /// Every set of members that can be left over after `group` has taken
  /// its share of `remaining`.
  private func mapOutcomes(_ group: Group, _ remaining: Set<Int>, _ pairs: [CBORItemPair])
    -> Set<Set<Int>>
  {
    switch group {
    case .entry(let bounds, let key, let cut, let value):
      let keyed = remaining.filter { key.accepts(pairs[$0].key) }
      let fitting = keyed.filter { value.accepts(pairs[$0].value) }.sorted()
      if cut, keyed.count != fitting.count { return [] }
      var outcomes = Set<Set<Int>>()
      for mask in 0..<(1 << fitting.count) {
        let taken = fitting.indices.filter { mask & (1 << $0) != 0 }.map { fitting[$0] }
        guard taken.count >= bounds.minimum, bounds.maximum.map({ taken.count <= $0 }) ?? true
        else { continue }
        outcomes.insert(remaining.subtracting(taken))
      }
      return outcomes
    case .choice(let parts):
      return parts.reduce(into: Set<Set<Int>>()) { $0.formUnion(mapOutcomes($1, remaining, pairs)) }
    case .sequence(let bounds, let parts):
      func once(_ from: Set<Set<Int>>) -> Set<Set<Int>> {
        var current = from
        for part in parts {
          var next = Set<Set<Int>>()
          for state in current { next.formUnion(mapOutcomes(part, state, pairs)) }
          current = next
        }
        return current
      }
      // A repetition either claims a member or changes nothing, so more
      // than minimum + count repetitions add no new outcome.
      let last = min(bounds.maximum ?? Int.max, bounds.minimum + pairs.count + 1)
      var outcomes = Set<Set<Int>>()
      var current: Set<Set<Int>> = [remaining]
      if bounds.minimum == 0, last >= 0 { outcomes.formUnion(current) }
      if last >= 1 {
        for repetition in 1...last {
          current = once(current)
          if repetition >= bounds.minimum { outcomes.formUnion(current) }
        }
      }
      return outcomes
    }
  }

  /// Every position `group` can end at when it starts at `position`.
  private func arrayOutcomes(_ group: Group, _ position: Int, _ items: [CBORItem]) -> Set<Int> {
    func repeated(_ bounds: Bounds, _ once: (Int) -> Set<Int>) -> Set<Int> {
      let last = min(bounds.maximum ?? Int.max, bounds.minimum + items.count + 1)
      var outcomes = Set<Int>()
      var current: Set<Int> = [position]
      if bounds.minimum == 0, last >= 0 { outcomes.formUnion(current) }
      if last >= 1 {
        for repetition in 1...last {
          current = current.reduce(into: Set<Int>()) { $0.formUnion(once($1)) }
          if repetition >= bounds.minimum { outcomes.formUnion(current) }
        }
      }
      return outcomes
    }
    switch group {
    case .entry(let bounds, _, _, let value):
      // Keys and cuts are documentation in an array.
      return repeated(bounds) { $0 < items.count && value.accepts(items[$0]) ? [$0 + 1] : [] }
    case .choice(let parts):
      return parts.reduce(into: Set<Int>()) { $0.formUnion(arrayOutcomes($1, position, items)) }
    case .sequence(let bounds, let parts):
      return repeated(bounds) { start in
        var current: Set<Int> = [start]
        for part in parts {
          current = current.reduce(into: Set<Int>()) {
            $0.formUnion(self.arrayOutcomes(part, $1, items))
          }
        }
        return current
      }
    }
  }

  // MARK: Tests

  func testMapsAgreeWithBruteForce() throws {
    var generator = Generator(state: 0x5eed_0001)
    var valid = 0
    var invalid = 0
    for round in 0..<1_000 {
      let parts = (0..<(1 + generator.below(4))).map { _ in Group.random(&generator, depth: 0) }
      let group = Group.sequence(Bounds(minimum: 1, maximum: 1), parts)
      let source = "root = { \(parts.map(\.text).joined(separator: ", ")) }"
      let schema = try CDDLSchema(source)
      for _ in 0..<8 {
        var pairs: [CBORItemPair] = []
        var used = Set<Int>()
        for _ in 0..<generator.below(6) {
          let key = generator.below(Self.keys.count)
          // Mostly distinct keys, as in real CBOR, with the odd duplicate.
          if !used.insert(key).inserted, generator.below(8) != 0 { continue }
          pairs.append(.init(key: Self.keys[key], value: generator.pick(Self.values)))
        }
        let expected = mapOutcomes(group, Set(pairs.indices), pairs).contains([])
        let result = schema.validate(.map(pairs))
        if result.isValid != expected {
          return XCTFail(
            "round \(round): \(source) against \(pairs.map { "\($0.key): \($0.value)" }): validator says \(result.isValid) (\(result.errors)), every assignment tried says \(expected)"
          )
        }
        if !result.isValid {
          XCTAssertEqual(result.errors.first?.kind, .mismatch, source)
        }
        if expected { valid += 1 } else { invalid += 1 }
      }
    }
    // The cases must exercise both verdicts to mean anything.
    XCTAssertGreaterThan(valid, 500)
    XCTAssertGreaterThan(invalid, 500)
  }

  func testArraysAgreeWithBruteForce() throws {
    var generator = Generator(state: 0x5eed_0002)
    var valid = 0
    var invalid = 0
    for round in 0..<1_000 {
      let parts = (0..<(1 + generator.below(4))).map { _ in Group.random(&generator, depth: 0) }
      let group = Group.sequence(Bounds(minimum: 1, maximum: 1), parts)
      let source = "root = [\(parts.map(\.text).joined(separator: ", "))]"
      let schema = try CDDLSchema(source)
      for _ in 0..<8 {
        let items = (0..<generator.below(7)).map { _ in generator.pick(Self.values) }
        let expected = arrayOutcomes(group, 0, items).contains(items.count)
        let result = schema.validate(.array(items))
        if result.isValid != expected {
          return XCTFail(
            "round \(round): \(source) against \(items): validator says \(result.isValid) (\(result.errors)), every assignment tried says \(expected)"
          )
        }
        if !result.isValid {
          XCTAssertEqual(result.errors.first?.kind, .mismatch, source)
        }
        if expected { valid += 1 } else { invalid += 1 }
      }
    }
    XCTAssertGreaterThan(valid, 500)
    XCTAssertGreaterThan(invalid, 500)
  }
}
