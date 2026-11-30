//! A JSON Schema subset checker (type, `required`, `enum`, `properties`, `items`,
//! `additionalProperties`, local `$ref`, `oneOf`) for the rule schema and payload goldens.
//!
//! Draft 2020-12 semantics for the supported keywords: `$ref` applies alongside its siblings,
//! `items` is a single schema, `1.0` is an integer and equals `1` in `enum`. A schema using any
//! other keyword is refused at [`Schema::compile`] rather than half-checked, so a schema never
//! promises a constraint the checker skips; only annotations (`title`, `description`, `format`
//! and the like) are ignored.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde_json::{Map, Number, Value};

/// Keywords that never affect validity here: annotations (`format` is one in 2020-12) and
/// containers that are only reached through `$ref`.
const IGNORED: [&str; 10] = [
    "$schema",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "format",
];

/// A schema, checked to use only supported keywords, with every `$ref` resolved.
#[derive(Clone, Debug)]
pub struct Schema {
    /// The root schema is node 0.
    nodes: Vec<Node>,
}

type NodeId = usize;

#[derive(Clone, Debug)]
enum Node {
    /// `true` or `{}`.
    Any,
    /// `false`.
    Nothing,
    Checks(Checks),
}

#[derive(Clone, Debug, Default)]
struct Checks {
    types: Option<Vec<JsonType>>,
    required: Vec<String>,
    allowed: Option<Vec<Value>>,
    properties: BTreeMap<String, NodeId>,
    additional: Option<NodeId>,
    items: Option<NodeId>,
    reference: Option<NodeId>,
    one_of: Vec<NodeId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonType {
    Null,
    Boolean,
    Integer,
    Number,
    String,
    Array,
    Object,
}

/// A schema [`Schema::compile`] refused: malformed, or outside the supported subset.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("schema at #{pointer}: {reason}")]
pub struct SchemaError {
    /// JSON pointer into the schema.
    pub pointer: String,
    /// What is wrong there.
    pub reason: String,
}

/// The keyword an instance failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keyword {
    /// `type`.
    Type,
    /// `required`.
    Required,
    /// `enum`.
    Enum,
    /// `additionalProperties`.
    AdditionalProperties,
    /// `oneOf`.
    OneOf,
    /// The `false` schema.
    False,
}

/// One way an instance fails its schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// JSON pointer to the failing value in the instance; empty for the root.
    pub instance: String,
    /// The keyword it failed.
    pub keyword: Keyword,
    /// A readable explanation.
    pub message: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at \"{}\": {}", self.instance, self.message)
    }
}

impl Schema {
    /// Checks `schema` and resolves its references.
    ///
    /// # Errors
    ///
    /// An unsupported keyword anywhere in the schema (including unused `$defs`), a malformed
    /// keyword value, a `$ref` that is not a local JSON pointer or points at nothing, or a
    /// loop of `$ref` and `oneOf` that never moves into the instance.
    pub fn compile(schema: &Value) -> Result<Self, SchemaError> {
        let mut compiler = Compiler {
            root: schema,
            nodes: Vec::new(),
            pointers: Vec::new(),
            ids: HashMap::new(),
        };
        compiler.compile(String::new())?;
        compiler.reject_loops()?;
        Ok(Self {
            nodes: compiler.nodes,
        })
    }

    /// Validates `instance`.
    ///
    /// # Errors
    ///
    /// Every violation found, in schema order.
    pub fn validate(&self, instance: &Value) -> Result<(), Vec<Violation>> {
        let mut violations = Vec::new();
        self.check(0, instance, "", &mut violations);
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }

    fn check(&self, id: NodeId, instance: &Value, at: &str, out: &mut Vec<Violation>) {
        let violation = |keyword, message| Violation {
            instance: at.to_owned(),
            keyword,
            message,
        };
        let checks = match self.nodes.get(id) {
            Some(Node::Checks(checks)) => checks,
            Some(Node::Nothing) => {
                out.push(violation(
                    Keyword::False,
                    "no value is allowed here".to_owned(),
                ));
                return;
            }
            Some(Node::Any) | None => return,
        };
        if let Some(types) = &checks.types
            && !types.iter().any(|ty| ty.matches(instance))
        {
            let message = format!("expected type {types:?}, found {instance}");
            out.push(violation(Keyword::Type, message));
        }
        if let Some(allowed) = &checks.allowed
            && !allowed.iter().any(|value| json_equal(value, instance))
        {
            let message = format!("{instance} is not in the enum");
            out.push(violation(Keyword::Enum, message));
        }
        if let Value::Object(object) = instance {
            for name in checks
                .required
                .iter()
                .filter(|name| !object.contains_key(*name))
            {
                let message = format!("missing required property {name:?}");
                out.push(violation(Keyword::Required, message));
            }
            for (name, value) in object {
                let child = child_pointer(at, name);
                match (checks.properties.get(name), checks.additional) {
                    (Some(&property), _) => self.check(property, value, &child, out),
                    (None, Some(additional)) => {
                        if matches!(self.nodes.get(additional), Some(Node::Nothing)) {
                            out.push(Violation {
                                instance: child,
                                keyword: Keyword::AdditionalProperties,
                                message: format!("property {name:?} is not allowed"),
                            });
                        } else {
                            self.check(additional, value, &child, out);
                        }
                    }
                    (None, None) => {}
                }
            }
        }
        if let (Some(items), Value::Array(array)) = (checks.items, instance) {
            for (index, value) in array.iter().enumerate() {
                self.check(items, value, &format!("{at}/{index}"), out);
            }
        }
        if let Some(reference) = checks.reference {
            self.check(reference, instance, at, out);
        }
        if !checks.one_of.is_empty() {
            let matched = checks
                .one_of
                .iter()
                .filter(|&&branch| {
                    let mut scratch = Vec::new();
                    self.check(branch, instance, at, &mut scratch);
                    scratch.is_empty()
                })
                .count();
            if matched != 1 {
                let message = format!("matched {matched} of {} oneOf schemas", checks.one_of.len());
                out.push(violation(Keyword::OneOf, message));
            }
        }
    }
}

struct Compiler<'a> {
    root: &'a Value,
    nodes: Vec<Node>,
    /// The schema pointer of each node, for errors.
    pointers: Vec<String>,
    ids: HashMap<String, NodeId>,
}

impl<'a> Compiler<'a> {
    /// Compiles the schema at `pointer` (an RFC 6901 pointer into the root) once; a second
    /// visit, through a `$ref` or a cycle, returns the same node.
    fn compile(&mut self, pointer: String) -> Result<NodeId, SchemaError> {
        if let Some(&id) = self.ids.get(&pointer) {
            return Ok(id);
        }
        let root = self.root;
        let Some(value) = root.pointer(&pointer) else {
            return Err(schema_error(&pointer, "nothing at this pointer"));
        };
        let id = self.nodes.len();
        self.nodes.push(Node::Any);
        self.pointers.push(pointer.clone());
        self.ids.insert(pointer.clone(), id);
        let node = match value {
            Value::Bool(true) => Node::Any,
            Value::Bool(false) => Node::Nothing,
            Value::Object(keywords) => Node::Checks(self.checks(&pointer, keywords)?),
            _ => return Err(schema_error(&pointer, "a schema is an object or a boolean")),
        };
        if let Some(slot) = self.nodes.get_mut(id) {
            *slot = node;
        }
        Ok(id)
    }

    fn checks(
        &mut self,
        at: &str,
        keywords: &'a Map<String, Value>,
    ) -> Result<Checks, SchemaError> {
        let mut checks = Checks::default();
        for (keyword, value) in keywords {
            let here = child_pointer(at, keyword);
            let malformed = |reason: &str| schema_error(&here, reason);
            match keyword.as_str() {
                "type" => {
                    checks.types = Some(parse_types(value).ok_or_else(|| {
                        malformed("type is a type name or a non-empty array of them")
                    })?)
                }
                "required" => {
                    checks.required = value
                        .as_array()
                        .and_then(|names| {
                            names
                                .iter()
                                .map(|n| n.as_str().map(str::to_owned))
                                .collect()
                        })
                        .ok_or_else(|| malformed("required is an array of strings"))?;
                }
                "enum" => {
                    let values = value
                        .as_array()
                        .ok_or_else(|| malformed("enum is an array"))?;
                    checks.allowed = Some(values.clone());
                }
                "properties" => {
                    let properties = value
                        .as_object()
                        .ok_or_else(|| malformed("properties is an object"))?;
                    for name in properties.keys() {
                        let id = self.compile(child_pointer(&here, name))?;
                        checks.properties.insert(name.clone(), id);
                    }
                }
                "additionalProperties" => checks.additional = Some(self.compile(here)?),
                "items" if value.is_array() => {
                    return Err(malformed(
                        "array-form items is pre-2020-12; prefixItems is unsupported",
                    ));
                }
                "items" => checks.items = Some(self.compile(here)?),
                "$ref" => {
                    let reference = value
                        .as_str()
                        .ok_or_else(|| malformed("$ref is a string"))?;
                    let target = local_pointer(reference).ok_or_else(|| {
                        malformed("$ref must be a local JSON pointer such as #/$defs/name")
                    })?;
                    checks.reference = Some(self.compile(target)?);
                }
                "oneOf" => {
                    let branches = value
                        .as_array()
                        .filter(|branches| !branches.is_empty())
                        .ok_or_else(|| malformed("oneOf is a non-empty array"))?;
                    for index in 0..branches.len() {
                        checks.one_of.push(self.compile(format!("{here}/{index}"))?);
                    }
                }
                "$defs" | "definitions" => {
                    let defs = value
                        .as_object()
                        .ok_or_else(|| malformed("$defs is an object"))?;
                    // Compiled even when unused, so every definition is checked.
                    for name in defs.keys() {
                        self.compile(child_pointer(&here, name))?;
                    }
                }
                ignored if IGNORED.contains(&ignored) => {}
                _ => return Err(schema_error(&here, "unsupported keyword")),
            }
        }
        Ok(checks)
    }

    /// Refuses a cycle of `$ref` and `oneOf` edges: they apply to the same instance value, so
    /// following one would never end.
    fn reject_loops(&self) -> Result<(), SchemaError> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            New,
            OnPath,
            Done,
        }
        fn visit(nodes: &[Node], marks: &mut [Mark], id: NodeId) -> Option<NodeId> {
            match marks.get(id) {
                Some(Mark::OnPath) => return Some(id),
                Some(Mark::Done) | None => return None,
                Some(Mark::New) => {}
            }
            marks[id] = Mark::OnPath;
            if let Some(Node::Checks(checks)) = nodes.get(id) {
                for &next in checks.reference.iter().chain(&checks.one_of) {
                    if let Some(looped) = visit(nodes, marks, next) {
                        return Some(looped);
                    }
                }
            }
            marks[id] = Mark::Done;
            None
        }
        let mut marks = vec![Mark::New; self.nodes.len()];
        for id in 0..self.nodes.len() {
            if let Some(looped) = visit(&self.nodes, &mut marks, id) {
                let pointer = self.pointers.get(looped).map_or("", String::as_str);
                return Err(schema_error(
                    pointer,
                    "$ref or oneOf loops back here without descending",
                ));
            }
        }
        Ok(())
    }
}

impl JsonType {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "null" => Self::Null,
            "boolean" => Self::Boolean,
            "integer" => Self::Integer,
            "number" => Self::Number,
            "string" => Self::String,
            "array" => Self::Array,
            "object" => Self::Object,
            _ => return None,
        })
    }

    fn matches(self, value: &Value) -> bool {
        match (self, value) {
            (Self::Null, Value::Null)
            | (Self::Boolean, Value::Bool(_))
            | (Self::Number, Value::Number(_))
            | (Self::String, Value::String(_))
            | (Self::Array, Value::Array(_))
            | (Self::Object, Value::Object(_)) => true,
            (Self::Integer, Value::Number(number)) => is_integer(number),
            _ => false,
        }
    }
}

fn parse_types(value: &Value) -> Option<Vec<JsonType>> {
    match value {
        Value::String(name) => Some(vec![JsonType::parse(name)?]),
        Value::Array(names) if !names.is_empty() => names
            .iter()
            .map(|name| name.as_str().and_then(JsonType::parse))
            .collect(),
        _ => None,
    }
}

/// Integers include floats with no fractional part, as 2020-12 says.
fn is_integer(number: &Number) -> bool {
    number.is_i64() || number.is_u64() || number.as_f64().is_some_and(|f| f.fract() == 0.0)
}

/// JSON equality: numbers compare by value, so `1` equals `1.0`.
fn json_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            match (x.as_i64(), y.as_i64(), x.as_u64(), y.as_u64()) {
                (Some(x), Some(y), _, _) => x == y,
                (_, _, Some(x), Some(y)) => x == y,
                _ => x.as_f64() == y.as_f64(),
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| json_equal(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, x)| y.get(key).is_some_and(|y| json_equal(x, y)))
        }
        _ => a == b,
    }
}

/// `at` extended by one reference token, escaped per RFC 6901.
fn child_pointer(at: &str, token: &str) -> String {
    format!("{at}/{}", token.replace('~', "~0").replace('/', "~1"))
}

/// The JSON pointer in a local `$ref` (`#` or `#/...`), percent-decoded as a URI fragment.
fn local_pointer(reference: &str) -> Option<String> {
    let fragment = reference.strip_prefix('#')?;
    let mut bytes = Vec::with_capacity(fragment.len());
    let mut rest = fragment.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let hex = tail.get(..2)?;
            bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = tail.get(2..)?;
        } else {
            bytes.push(byte);
            rest = tail;
        }
    }
    let pointer = String::from_utf8(bytes).ok()?;
    (pointer.is_empty() || pointer.starts_with('/')).then_some(pointer)
}

fn schema_error(pointer: &str, reason: &str) -> SchemaError {
    SchemaError {
        pointer: pointer.to_owned(),
        reason: reason.to_owned(),
    }
}
