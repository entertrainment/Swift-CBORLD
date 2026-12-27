import CBORLD
import Foundation

/// Checks tool arguments against a tool's input schema.
///
/// This implements the part of JSON Schema 2020-12 that tool input schemas
/// here use. A schema that uses any other keyword is refused when its tool is
/// registered, so a constraint is never accepted and then not enforced.
enum JSONSchemaValidator {
  static let dialect = "https://json-schema.org/draft/2020-12/schema"

  /// Keywords that constrain an instance.
  static let assertionKeywords: Set<String> = [
    "type", "enum", "const",
    "properties", "required", "additionalProperties", "minProperties", "maxProperties",
    "items", "minItems", "maxItems",
    "minLength", "maxLength",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "allOf", "anyOf", "oneOf", "not",
  ]

  /// Keywords that describe a schema without constraining an instance.
  /// `format` is an annotation in 2020-12 unless a vocabulary says otherwise.
  static let annotationKeywords: Set<String> = [
    "$schema", "$comment", "title", "description", "default", "examples", "deprecated",
    "readOnly", "writeOnly", "format",
  ]

  static let typeNames: Set<String> = [
    "object", "array", "string", "integer", "number", "boolean", "null",
  ]

  /// Nesting beyond this is refused in schemas and reported in instances.
  static let maximumDepth = 64

  // MARK: Checking a schema

  /// Why `schema` cannot be used as a tool input schema, or `nil` when it
  /// can. The root must be an object schema.
  static func problem(inToolInputSchema schema: JSONValue) -> String? {
    guard let object = schema.objectValue else { return "the schema is not a JSON object" }
    guard object["type"] == .string("object") else {
      return "the schema root must have \"type\": \"object\""
    }
    return problem(in: schema, path: "", depth: 0)
  }

  private static func problem(in schema: JSONValue, path: String, depth: Int) -> String? {
    if case .bool = schema { return nil }
    let place = path.isEmpty ? "the schema root" : path
    guard let object = schema.objectValue else {
      return "\(place) is not a schema (an object or a boolean)"
    }
    guard depth < maximumDepth else { return "\(place) is nested too deeply" }

    for (keyword, value) in object.sorted(by: { $0.key < $1.key }) {
      let here = "\(path)/\(keyword)"
      if keyword.hasPrefix("x-") { continue }
      if annotationKeywords.contains(keyword) {
        if keyword == "$schema", value != .string(dialect) {
          return "\(here) names an unsupported dialect; only \(dialect) is supported"
        }
        continue
      }
      guard assertionKeywords.contains(keyword) else {
        return "\(here) is not a supported JSON Schema keyword"
      }
      switch keyword {
      case "type":
        let names = value.stringValue.map { [JSONValue.string($0)] } ?? value.arrayValue ?? []
        guard !names.isEmpty,
          names.allSatisfy({ $0.stringValue.map(typeNames.contains) ?? false })
        else { return "\(here) must be a JSON Schema type name or a list of them" }
      case "enum":
        guard let values = value.arrayValue, !values.isEmpty else {
          return "\(here) must be a non-empty array"
        }
      case "const":
        break
      case "required":
        guard let names = value.arrayValue, names.allSatisfy({ $0.stringValue != nil }) else {
          return "\(here) must be an array of strings"
        }
      case "properties":
        guard let properties = value.objectValue else { return "\(here) must be an object" }
        for (name, subschema) in properties.sorted(by: { $0.key < $1.key }) {
          if let problem = problem(in: subschema, path: "\(here)/\(name)", depth: depth + 1) {
            return problem
          }
        }
      case "additionalProperties", "items", "not":
        if let problem = problem(in: value, path: here, depth: depth + 1) { return problem }
      case "allOf", "anyOf", "oneOf":
        guard let subschemas = value.arrayValue, !subschemas.isEmpty else {
          return "\(here) must be a non-empty array of schemas"
        }
        for (index, subschema) in subschemas.enumerated() {
          if let problem = problem(in: subschema, path: "\(here)/\(index)", depth: depth + 1) {
            return problem
          }
        }
      case "minProperties", "maxProperties", "minItems", "maxItems", "minLength", "maxLength":
        guard case .integer(let bound) = value, bound >= 0 else {
          return "\(here) must be a non-negative integer"
        }
      default:
        // minimum, maximum, exclusiveMinimum, exclusiveMaximum
        guard number(value) != nil else { return "\(here) must be a number" }
      }
    }
    return nil
  }

  // MARK: Checking an instance

  /// The first way `instance` violates `schema`, or `nil` when it satisfies
  /// it. `path` names the instance in the message.
  static func violation(
    of instance: JSONValue,
    against schema: JSONValue,
    path: String = "arguments",
    depth: Int = 0
  ) -> String? {
    if case .bool(let allowed) = schema {
      return allowed ? nil : "\(path) is not allowed"
    }
    guard let object = schema.objectValue else { return nil }
    guard depth < maximumDepth else { return "\(path) is nested too deeply to validate" }

    if let type = object["type"] {
      let names = type.stringValue.map { [$0] } ?? (type.arrayValue ?? []).compactMap(\.stringValue)
      if !names.contains(where: { matches(instance, type: $0) }) {
        return
          "\(path) must be \(names.joined(separator: " or ")), not \(typeName(of: instance))"
      }
    }
    if let allowed = object["enum"]?.arrayValue, !allowed.contains(instance) {
      let list = allowed.compactMap { try? JSONText.string($0) }.joined(separator: ", ")
      return "\(path) must be one of \(list)"
    }
    if let constant = object["const"], constant != instance {
      return "\(path) must be \((try? JSONText.string(constant)) ?? "the required constant")"
    }

    switch instance {
    case .object(let members):
      let properties = object["properties"]?.objectValue ?? [:]
      for name in (object["required"]?.arrayValue ?? []).compactMap(\.stringValue)
      where members[name] == nil {
        return "\(path) is missing the required property \"\(name)\""
      }
      if case .integer(let minimum)? = object["minProperties"], members.count < minimum {
        return "\(path) must have at least \(minimum) properties"
      }
      if case .integer(let maximum)? = object["maxProperties"], members.count > maximum {
        return "\(path) must have at most \(maximum) properties"
      }
      for name in members.keys.sorted() {
        guard let value = members[name] else { continue }
        let here = "\(path).\(name)"
        if let subschema = properties[name] {
          if let violation = violation(of: value, against: subschema, path: here, depth: depth + 1)
          {
            return violation
          }
        } else if let additional = object["additionalProperties"] {
          if additional == .bool(false) {
            let known = properties.keys.sorted().joined(separator: ", ")
            return
              "\(path) has an unknown property \"\(name)\"\(known.isEmpty ? "" : "; the known properties are \(known)")"
          }
          if let violation = violation(of: value, against: additional, path: here, depth: depth + 1)
          {
            return violation
          }
        }
      }
    case .array(let elements):
      if case .integer(let minimum)? = object["minItems"], elements.count < minimum {
        return "\(path) must have at least \(minimum) items"
      }
      if case .integer(let maximum)? = object["maxItems"], elements.count > maximum {
        return "\(path) must have at most \(maximum) items"
      }
      if let items = object["items"] {
        for (index, element) in elements.enumerated() {
          if let violation = violation(
            of: element, against: items, path: "\(path)[\(index)]", depth: depth + 1)
          {
            return violation
          }
        }
      }
    case .string(let text):
      let length = text.unicodeScalars.count
      if case .integer(let minimum)? = object["minLength"], length < minimum {
        return "\(path) must be at least \(minimum) characters long"
      }
      if case .integer(let maximum)? = object["maxLength"], length > maximum {
        return "\(path) must be at most \(maximum) characters long"
      }
    case .integer, .number:
      guard let value = number(instance) else { break }
      if let minimum = object["minimum"].flatMap(number), value < minimum {
        return "\(path) must be at least \(text(object["minimum"]))"
      }
      if let maximum = object["maximum"].flatMap(number), value > maximum {
        return "\(path) must be at most \(text(object["maximum"]))"
      }
      if let minimum = object["exclusiveMinimum"].flatMap(number), value <= minimum {
        return "\(path) must be greater than \(text(object["exclusiveMinimum"]))"
      }
      if let maximum = object["exclusiveMaximum"].flatMap(number), value >= maximum {
        return "\(path) must be less than \(text(object["exclusiveMaximum"]))"
      }
    case .null, .bool:
      break
    }

    for subschema in object["allOf"]?.arrayValue ?? [] {
      if let violation = violation(of: instance, against: subschema, path: path, depth: depth + 1) {
        return violation
      }
    }
    if let subschemas = object["anyOf"]?.arrayValue,
      !subschemas.contains(where: {
        violation(of: instance, against: $0, path: path, depth: depth + 1) == nil
      })
    {
      return "\(path) does not match any of the allowed forms"
    }
    if let subschemas = object["oneOf"]?.arrayValue {
      let matching = subschemas.filter {
        violation(of: instance, against: $0, path: path, depth: depth + 1) == nil
      }.count
      if matching != 1 {
        return matching == 0
          ? "\(path) does not match any of the allowed forms"
          : "\(path) matches more than one of the mutually exclusive forms"
      }
    }
    if let negated = object["not"],
      violation(of: instance, against: negated, path: path, depth: depth + 1) == nil
    {
      return "\(path) has a form that is not allowed"
    }
    return nil
  }

  private static func matches(_ instance: JSONValue, type: String) -> Bool {
    switch (type, instance) {
    case ("object", .object), ("array", .array), ("string", .string), ("boolean", .bool),
      ("null", .null), ("integer", .integer), ("number", .integer), ("number", .number):
      true
    case ("integer", .number(let value)):
      value.isFinite && value.rounded() == value
    default:
      false
    }
  }

  private static func typeName(of instance: JSONValue) -> String {
    switch instance {
    case .null: "null"
    case .bool: "boolean"
    case .integer: "integer"
    case .number: "number"
    case .string: "string"
    case .array: "array"
    case .object: "object"
    }
  }

  private static func number(_ value: JSONValue) -> Double? {
    switch value {
    case .integer(let integer): Double(integer)
    case .number(let number): number
    default: nil
    }
  }

  private static func text(_ value: JSONValue?) -> String {
    value.flatMap { try? JSONText.string($0) } ?? "the bound"
  }
}
