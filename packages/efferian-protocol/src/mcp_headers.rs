//! SEP-2243 parameter headers derived from a frozen tool schema.

use std::collections::BTreeSet;

use base64::{Engine, prelude::BASE64_STANDARD};
use serde_json::{Map, Value};

use crate::{ValidationError, validate_http_header_name};

const EXTENSION: &str = "x-mcp-header";
const INVALID: ValidationError = ValidationError::InvalidField("x-mcp-header");
const MAX_VALUE_BYTES: usize = 4 * 1024;
const MAX_PARAM_BYTES: usize = 16 * 1024;

pub fn validate(schema: &Value) -> Result<(), ValidationError> {
    parameters(schema, None).map(|_| ())
}

pub fn project(
    schema: &Value,
    arguments: &Map<String, Value>,
) -> Result<Vec<(String, String)>, ValidationError> {
    parameters(schema, Some(arguments))
}

fn parameters(
    schema: &Value,
    arguments: Option<&Map<String, Value>>,
) -> Result<Vec<(String, String)>, ValidationError> {
    let mut projection = Projection::default();
    projection.visit(schema, Some(0), arguments, None)?;
    Ok(projection.headers)
}

#[derive(Default)]
struct Projection {
    names: BTreeSet<String>,
    headers: Vec<(String, String)>,
    bytes: usize,
}

impl Projection {
    fn visit(
        &mut self,
        node: &Value,
        depth: Option<usize>,
        arguments: Option<&Map<String, Value>>,
        argument: Option<&Value>,
    ) -> Result<(), ValidationError> {
        match node {
            Value::Object(schema) => {
                if let Some(name) = schema.get(EXTENSION) {
                    if !depth.is_some_and(|depth| (1..=16).contains(&depth))
                        || !matches!(
                            schema.get("type").and_then(Value::as_str),
                            Some("string" | "integer" | "boolean")
                        )
                    {
                        return Err(INVALID);
                    }
                    self.add(name, argument)?;
                }
                for (key, value) in schema {
                    match key.as_str() {
                        EXTENSION | "default" | "const" | "enum" | "examples"
                        | "dependentRequired" => {}
                        "properties" | "$defs" | "definitions" | "dependencies"
                        | "dependentSchemas" | "patternProperties" => {
                            if let Some(properties) = value.as_object() {
                                let next =
                                    depth.filter(|_| key == "properties").map(|depth| depth + 1);
                                for (name, schema) in properties {
                                    let arg = next.and_then(|_| arguments?.get(name));
                                    self.visit(schema, next, arg.and_then(Value::as_object), arg)?;
                                }
                            }
                        }
                        _ => self.visit(value, None, None, None)?,
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.visit(item, None, None, None)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn add(&mut self, name: &Value, argument: Option<&Value>) -> Result<(), ValidationError> {
        let suffix = name
            .as_str()
            .filter(|suffix| !suffix.is_empty())
            .ok_or(INVALID)?;
        let name = format!("Mcp-Param-{suffix}");
        validate_http_header_name(&name)?;
        if self.names.len() == 32 || !self.names.insert(name.to_ascii_lowercase()) {
            return Err(INVALID);
        }
        let value = match argument {
            None | Some(Value::Null) => return Ok(()),
            Some(Value::String(value)) => value.clone(),
            Some(value @ (Value::Bool(_) | Value::Number(_))) => value.to_string(),
            _ => return Err(INVALID),
        };
        if value.len() > MAX_VALUE_BYTES {
            return Err(INVALID);
        }
        let value = if value.starts_with(' ')
            || value.ends_with(' ')
            || value.bytes().any(|byte| !(0x20..=0x7e).contains(&byte))
            || (value.starts_with("=?base64?") && value.ends_with("?="))
        {
            format!("=?base64?{}?=", BASE64_STANDARD.encode(value))
        } else {
            value
        };
        self.bytes += name.len() + value.len();
        if value.len() > MAX_VALUE_BYTES || self.bytes > MAX_PARAM_BYTES {
            return Err(INVALID);
        }
        self.headers.push((name, value));
        Ok(())
    }
}
