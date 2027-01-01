use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{ToolDefinition, ToolSpec, validate_definition_size};
use crate::validation_error::{ToolValidationError, at};
use crate::{
    ArgBinding, EnvBinding, HttpBodyBinding, IoMode, ValidationError,
    action::validate_runtime_structure, validate::*, validate_egress_url_syntax,
};

type Checked = Result<(), ToolValidationError>;

impl ToolDefinition {
    /// Check a managed source before account lookup or target expansion. When
    /// checking locally, `has_account` reflects the presence of the shared slug.
    /// The Hub derives it from the resolved account ID.
    pub fn validate_source(&self, has_account: bool) -> Checked {
        self.validate_source_with_summary(has_account).map(drop)
    }

    /// Check a managed source and return its validated [`InputSchemaSummary`]
    /// from the same structural pass.
    pub fn validate_source_with_summary(
        &self,
        has_account: bool,
    ) -> Result<InputSchemaSummary, ToolValidationError> {
        let Some(summary) = self.validate_managed_inner(has_account, true)? else {
            return Err(ToolValidationError::new(
                "/input_schema",
                ValidationError::InvalidField("input schema"),
            ));
        };
        Ok(summary)
    }

    /// Fast structural validation for stored managed revisions (no schema
    /// complexity walk or regex compilation).
    pub(crate) fn validate_managed_structure(&self) -> Result<(), ValidationError> {
        self.validate_managed_inner(self.spec.account_id().is_some(), false)
            .map(drop)
            .map_err(|issue| issue.error)
    }

    fn validate_managed_inner(
        &self,
        has_account: bool,
        check_schema_details: bool,
    ) -> Result<Option<InputSchemaSummary>, ToolValidationError> {
        if check_schema_details {
            validate_definition_size(self).map_err(at(""))?;
        }
        let spec = &self.spec;
        let selector = spec.target_selector().ok_or_else(|| {
            ToolValidationError::new(
                "/spec/kind",
                ValidationError::InvalidField("managed tool kind"),
            )
        })?;
        selector.validate().map_err(at("/spec/target_selector"))?;
        if self
            .description
            .as_ref()
            .is_none_or(|s| !super::has_description_text(s))
        {
            return Err(ToolValidationError::new(
                "/description",
                ValidationError::InvalidField("tool description"),
            ));
        }
        let schema = self.input_schema.as_ref().ok_or_else(|| {
            ToolValidationError::new(
                "/input_schema",
                ValidationError::InvalidField("input schema"),
            )
        })?;
        let summary = if check_schema_details {
            Some(summarize_input_schema(schema).map_err(|issue| issue.under("input_schema"))?)
        } else {
            if !schema
                .as_object()
                .is_some_and(|obj| obj.get("type").and_then(Value::as_str) == Some("object"))
            {
                return Err(ToolValidationError::new(
                    "/input_schema",
                    ValidationError::InvalidField("input schema"),
                ));
            }
            None
        };
        let output = spec.max_output_bytes().unwrap_or_default();
        validate_runtime_structure(spec.runtime_ms(), output).map_err(|error| {
            let path = if error == ValidationError::RuntimeLimit {
                "/spec/runtime_ms"
            } else {
                "/spec/max_output_bytes"
            };
            ToolValidationError::new(path, error)
        })?;
        if spec.io_mode() == Some(IoMode::Json) && output == 0 {
            return Err(ToolValidationError::new(
                "/spec/max_output_bytes",
                ValidationError::OutputLimit,
            ));
        }
        if spec.account_id().is_some() && !has_account {
            return Err(ToolValidationError::new(
                "/spec/account_id",
                ValidationError::InvalidAccount,
            ));
        }

        let fields = SchemaFields::new(schema);
        let result = match spec {
            ToolSpec::Command {
                program,
                args,
                io,
                cwd,
                env,
                ..
            } => {
                validate_command_program(program).map_err(at("/spec/program"))?;
                fields.process(*io, args, cwd, env, has_account)
            }
            ToolSpec::Script {
                interpreter,
                code,
                args,
                io,
                cwd,
                env,
                ..
            } => {
                validate_script_interpreter(interpreter).map_err(at("/spec/interpreter"))?;
                validate_process_arg(code).map_err(at("/spec/code"))?;
                fields.process(*io, args, cwd, env, has_account)
            }
            ToolSpec::Http {
                base_url,
                path_segments,
                query,
                headers,
                body,
                ..
            } => {
                let url = validate_egress_url_syntax(base_url)
                    .map_err(ValidationError::from)
                    .map_err(at("/spec/base_url"))?;
                let url = check_http_base_url(url).map_err(at("/spec/base_url"))?;
                validate_http_headers_no_auth_collision(headers, None)
                    .map_err(at("/spec/headers"))?;
                for (index, binding) in path_segments.iter().enumerate() {
                    fields
                        .binding(binding, validate_http_path_segment)
                        .map_err(|issue| {
                            issue
                                .under(&index.to_string())
                                .under("path_segments")
                                .under("spec")
                        })?;
                }
                for (name, header) in headers {
                    validate_http_tool_header_name(name)
                        .map_err(at(""))
                        .and_then(|_| fields.binding(header, validate_http_header_value))
                        .map_err(|issue| issue.under(name).under("headers").under("spec"))?;
                }
                for (key, binding) in query {
                    fields
                        .binding(binding, |_| Ok(()))
                        .map_err(|issue| issue.under(key).under("query").under("spec"))?;
                }
                let literal_parts: Vec<String> = path_segments
                    .iter()
                    .map(|binding| match binding {
                        ArgBinding::Literal { value } => value.clone(),
                        // Dynamic path segments must be non-empty (>= 1 byte).
                        ArgBinding::Arg { .. } => "x".to_owned(),
                    })
                    .collect();
                let literal_query: BTreeMap<String, String> = query
                    .iter()
                    .map(|(key, binding)| {
                        let value = match binding {
                            ArgBinding::Literal { value } => value.clone(),
                            ArgBinding::Arg { .. } => String::new(),
                        };
                        (key.clone(), value)
                    })
                    .collect();
                resolve_http_url(&url, &literal_parts, &literal_query)
                    .map_err(at("/spec/base_url"))?;
                match body {
                    Some(HttpBodyBinding::ArgText { name }) => fields.required(name, true),
                    Some(HttpBodyBinding::ArgJson { name }) => fields.required(name, false),
                    Some(HttpBodyBinding::LiteralJson { value })
                        if !crate::strict_json::within_depth(value, crate::MAX_JSON_DEPTH) =>
                    {
                        Err(ToolValidationError::new(
                            "/value",
                            ValidationError::InvalidField("HTTP JSON body depth"),
                        ))
                    }
                    _ => Ok(()),
                }
                .map_err(|issue| issue.under("body").under("spec"))
            }
            ToolSpec::Ssh {
                host,
                port,
                user,
                command,
                args,
                known_hosts_file,
                identity_file,
                ..
            } => {
                if has_account == identity_file.is_some() {
                    return Err(ToolValidationError::new(
                        "/spec/identity_file",
                        ValidationError::InvalidAccount,
                    ));
                }
                validate_ssh_fields(
                    host,
                    *port,
                    user,
                    command,
                    known_hosts_file,
                    identity_file.as_deref(),
                )
                .map_err(|issue| issue.under("spec"))?;
                fields.args(args, |text| validate_ssh_command_token(text, true))
            }
            ToolSpec::UpstreamRef { .. } => Err(ToolValidationError::new(
                "/spec/kind",
                ValidationError::InvalidField("managed tool kind"),
            )),
        };
        result.map(|()| summary)
    }
}

/// A successful example does not prove that a bound field is always present
/// or that a textual representation exists for every permitted input.
struct SchemaFields<'a> {
    properties: Option<&'a serde_json::Map<String, Value>>,
    required: BTreeSet<&'a str>,
}

impl<'a> SchemaFields<'a> {
    fn new(schema: &'a Value) -> Self {
        Self {
            properties: schema.get("properties").and_then(Value::as_object),
            required: schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect(),
        }
    }

    fn required(&self, name: &str, text: bool) -> Checked {
        let field = self
            .properties
            .and_then(|fields| fields.get(name))
            .filter(|_| self.required.contains(name))
            .ok_or_else(|| {
                ToolValidationError::new(
                    "/name",
                    ValidationError::InvalidField("required input property"),
                )
            })?;
        if text && !text_type(field.get("type")) {
            return Err(ToolValidationError::new(
                "/name",
                ValidationError::InvalidTextArgument,
            ));
        }
        Ok(())
    }

    fn binding(
        &self,
        binding: &ArgBinding,
        validate: impl FnOnce(&str) -> Result<(), ValidationError>,
    ) -> Checked {
        match binding {
            ArgBinding::Literal { value } => validate(value).map_err(at("/value")),
            ArgBinding::Arg { name } => self.required(name, true),
        }
    }

    fn args(
        &self,
        args: &[ArgBinding],
        validate: impl Fn(&str) -> Result<(), ValidationError>,
    ) -> Checked {
        for (index, arg) in args.iter().enumerate() {
            self.binding(arg, &validate)
                .map_err(|issue| issue.under(&index.to_string()).under("args").under("spec"))?;
        }
        Ok(())
    }

    fn process(
        &self,
        io: IoMode,
        args: &[ArgBinding],
        cwd: &str,
        env: &BTreeMap<String, EnvBinding>,
        has_account: bool,
    ) -> Checked {
        validate_absolute_path_syntax(cwd).map_err(at("/spec/cwd"))?;
        if io == IoMode::Json && !args.is_empty() {
            return Err(ToolValidationError::new(
                "/spec/args",
                ValidationError::InvalidField("JSON process arguments"),
            ));
        }
        self.args(args, validate_process_arg)?;
        for (name, binding) in env {
            validate_env_var_name(name)
                .and_then(|_| match binding {
                    EnvBinding::Literal { value } => validate_env_var_value(value),
                    EnvBinding::Secret { key } if has_account => validate_secret_key(key),
                    EnvBinding::Secret { .. } => Err(ValidationError::InvalidAccount),
                })
                .map_err(|error| {
                    ToolValidationError::new("", error)
                        .under(name)
                        .under("env")
                        .under("spec")
                })?;
        }
        // A process only consumes credentials through explicitly bound keys.
        if has_account
            && !env
                .values()
                .any(|binding| matches!(binding, EnvBinding::Secret { .. }))
        {
            return Err(ToolValidationError::new(
                "/spec/account_id",
                ValidationError::InvalidAccount,
            ));
        }
        Ok(())
    }
}

fn text_type(kind: Option<&Value>) -> bool {
    fn scalar(value: &Value) -> bool {
        matches!(
            value.as_str(),
            Some("string" | "number" | "integer" | "boolean")
        )
    }
    match kind {
        // A valid type array is unique. Keep repeated references to a single
        // field cheap even for malformed schemas awaiting compilation.
        Some(Value::Array(types)) => (1..=4).contains(&types.len()) && types.iter().all(scalar),
        Some(value) => scalar(value),
        None => false,
    }
}
