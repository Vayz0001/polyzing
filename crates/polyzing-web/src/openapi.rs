//! The hand-written OpenAPI document, embedded, and the operations it lists (A §8.1).
//!
//! [`operations`] reads the `paths` of `docs/openapi.yaml` with a line reader instead of a
//! YAML parser, which would be a dependency for one list. So the document keeps one layout under
//! `paths`: a path at two spaces, each method at four, and each operation's `x-polyzing-unit`
//! and `x-polyzing-milestone` at six. The routes test (U00b3) and the real-binary probe (U25a)
//! send a request to every operation it returns. Filled by U00b3.

use axum::http::Method;

/// `docs/openapi.yaml`, served at `GET /v1/openapi.yaml`.
pub const SPEC: &str = include_str!("../../../docs/openapi.yaml");

/// The methods an operation can document.
const METHODS: [&str; 5] = ["get", "put", "post", "patch", "delete"];

/// The other keys a path item may have. Anything else, such as `options`, `head`, `trace` or
/// `$ref`, is refused, so no operation is silently left out of the probes.
const PATH_ITEM_KEYS: [&str; 3] = ["parameters", "summary", "description"];

/// One documented operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation<'a> {
    /// Its method.
    pub method: Method,
    /// Its path template, such as `/v1/alerts/{id}`.
    pub path: &'a str,
    /// The unit that builds it, such as `U18`.
    pub unit: &'a str,
    /// The milestone it belongs to; its acceptance allows no 501 on it.
    pub milestone: u8,
}

/// Why the document's `paths` could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    /// The document has no top-level `paths:` line.
    #[error("the document has no top-level paths")]
    NoPaths,
    /// An operation without `x-polyzing-unit`; the line of its method.
    #[error("line {0}: the operation has no x-polyzing-unit")]
    MissingUnit(usize),
    /// An operation without `x-polyzing-milestone`; the line of its method.
    #[error("line {0}: the operation has no x-polyzing-milestone")]
    MissingMilestone(usize),
    /// A milestone that is not 1, 2 or 3; its line.
    #[error("line {0}: the milestone is not 1, 2 or 3")]
    BadMilestone(usize),
    /// A method and path documented twice; the line of the second.
    #[error("line {0}: the operation is documented twice")]
    Duplicate(usize),
    /// A key under `paths` that is not a path, or a path-item key that is not one of the five
    /// methods or `parameters`, `summary` and `description`; its line.
    #[error("line {0}: unsupported key under paths")]
    UnsupportedKey(usize),
}

/// An operation whose lines are still being read.
struct Open<'a> {
    method: Method,
    path: &'a str,
    line: usize,
    unit: Option<&'a str>,
    milestone: Option<u8>,
}

/// Every operation under `paths` in `spec`, in document order.
///
/// # Errors
///
/// [`SpecError`] when `paths` is missing, holds a key outside the layout, an operation lacks its
/// unit or milestone, a milestone is not 1 to 3, or an operation appears twice.
pub fn operations(spec: &str) -> Result<Vec<Operation<'_>>, SpecError> {
    let mut lines = spec.lines().zip(1..);
    if !lines.by_ref().any(|(line, _)| line == "paths:") {
        return Err(SpecError::NoPaths);
    }
    let mut found = Vec::new();
    let mut path = None;
    let mut open: Option<Open<'_>> = None;
    for (line, number) in lines {
        let text = line.trim_start_matches(' ');
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        match line.len() - text.len() {
            // The next top-level key ends `paths`.
            0 => break,
            2 => {
                close(open.take(), &mut found)?;
                let key = text
                    .strip_suffix(':')
                    .filter(|key| key.starts_with('/'))
                    .ok_or(SpecError::UnsupportedKey(number))?;
                path = Some(key);
            }
            4 => {
                close(open.take(), &mut found)?;
                let (key, rest) = text
                    .split_once(':')
                    .ok_or(SpecError::UnsupportedKey(number))?;
                if PATH_ITEM_KEYS.contains(&key) {
                    continue;
                }
                let method = Some(key)
                    .filter(|key| METHODS.contains(key) && rest.is_empty())
                    .and_then(|key| Method::from_bytes(key.to_ascii_uppercase().as_bytes()).ok())
                    .ok_or(SpecError::UnsupportedKey(number))?;
                let path = path.ok_or(SpecError::UnsupportedKey(number))?;
                open = Some(Open {
                    method,
                    path,
                    line: number,
                    unit: None,
                    milestone: None,
                });
            }
            6 => {
                if let Some(operation) = open.as_mut() {
                    read_extension(operation, text, number)?;
                }
            }
            _ => {}
        }
    }
    close(open, &mut found)?;
    Ok(found)
}

/// Records an `x-polyzing-*` line of `operation`; other lines are documentation.
fn read_extension<'a>(
    operation: &mut Open<'a>,
    text: &'a str,
    number: usize,
) -> Result<(), SpecError> {
    if let Some(unit) = text.strip_prefix("x-polyzing-unit: ") {
        operation.unit = Some(unit.trim());
    } else if let Some(milestone) = text.strip_prefix("x-polyzing-milestone: ") {
        let milestone = milestone
            .trim()
            .parse()
            .ok()
            .filter(|value| (1..=3).contains(value))
            .ok_or(SpecError::BadMilestone(number))?;
        operation.milestone = Some(milestone);
    }
    Ok(())
}

/// Adds a finished operation to `found`.
fn close<'a>(open: Option<Open<'a>>, found: &mut Vec<Operation<'a>>) -> Result<(), SpecError> {
    let Some(open) = open else {
        return Ok(());
    };
    let unit = open.unit.ok_or(SpecError::MissingUnit(open.line))?;
    let milestone = open
        .milestone
        .ok_or(SpecError::MissingMilestone(open.line))?;
    if found
        .iter()
        .any(|known: &Operation<'_>| known.method == open.method && known.path == open.path)
    {
        return Err(SpecError::Duplicate(open.line));
    }
    found.push(Operation {
        method: open.method,
        path: open.path,
        unit,
        milestone,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "openapi: 3.1.0
info:
  title: t
paths:
  /v1/a:
    # a comment
    get:
      summary: Read
      x-polyzing-unit: U18
      x-polyzing-milestone: 1
      responses:
        '200':
          description: ok
    post:
      x-polyzing-milestone: 2
      x-polyzing-unit: U14

  /v1/a/{id}:
    parameters:
      - name: id
    delete:
      x-polyzing-unit: U21a
      x-polyzing-milestone: 3
webhooks:
  alert:
    post:
      x-polyzing-unit: U99
      x-polyzing-milestone: 1
";

    #[test]
    fn reads_every_operation_under_paths_only() {
        let found = operations(DOC).unwrap();
        let summary: Vec<_> = found
            .iter()
            .map(|op| (op.method.as_str(), op.path, op.unit, op.milestone))
            .collect();
        assert_eq!(
            summary,
            [
                ("GET", "/v1/a", "U18", 1),
                ("POST", "/v1/a", "U14", 2),
                ("DELETE", "/v1/a/{id}", "U21a", 3),
            ]
        );
    }

    #[test]
    fn refuses_operations_without_unit_or_milestone() {
        let no_unit = "paths:\n  /x:\n    get:\n      x-polyzing-milestone: 1\n";
        assert_eq!(operations(no_unit), Err(SpecError::MissingUnit(3)));
        let no_milestone = "paths:\n  /x:\n    get:\n      x-polyzing-unit: U1\n";
        assert_eq!(
            operations(no_milestone),
            Err(SpecError::MissingMilestone(3))
        );
    }

    #[test]
    fn refuses_bad_milestones_duplicates_and_a_missing_paths_key() {
        for milestone in ["0", "4", "x", ""] {
            let doc = format!("paths:\n  /x:\n    get:\n      x-polyzing-milestone: {milestone}\n");
            assert_eq!(
                operations(&doc),
                Err(SpecError::BadMilestone(4)),
                "{milestone:?}"
            );
        }
        let operation = "    get:\n      x-polyzing-unit: U1\n      x-polyzing-milestone: 1\n";
        let twice = format!("paths:\n  /x:\n{operation}  /x:\n{operation}");
        assert_eq!(operations(&twice), Err(SpecError::Duplicate(7)));
        assert_eq!(operations("openapi: 3.1.0\n"), Err(SpecError::NoPaths));
        assert_eq!(operations(""), Err(SpecError::NoPaths));
        assert_eq!(operations("paths:\n"), Ok(Vec::new()));
    }

    #[test]
    fn refuses_keys_outside_the_layout() {
        for key in [
            "options:",
            "head:",
            "trace:",
            "$ref: '#/x'",
            "servers:",
            "x-note: a",
            "get: {}",
        ] {
            let doc = format!("paths:\n  /x:\n    {key}\n");
            assert_eq!(operations(&doc), Err(SpecError::UnsupportedKey(3)), "{key}");
        }
        for key in ["x-note:", "components:", "v1/x:", "'/x':"] {
            let doc = format!("paths:\n  {key}\n");
            assert_eq!(operations(&doc), Err(SpecError::UnsupportedKey(2)), "{key}");
        }
        let fine = "paths:\n  /x:\n    summary: X\n    description: |-\n      text\n    parameters:\n      - name: id\n";
        assert_eq!(operations(fine), Ok(Vec::new()));
    }

    #[test]
    fn the_embedded_document_reads() {
        let found = operations(SPEC).unwrap();
        assert!(found.len() > 50, "{}", found.len());
    }
}
