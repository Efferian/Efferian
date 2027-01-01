//! Express the cross-field constraints that the OpenAPI derive cannot infer
//! from the shared catalog types. Every lookup returns an error if an expected
//! schema name changes so `gate_openapi_drift` catches drift immediately.

use std::collections::BTreeMap;

use efferian_protocol::{
    DEFAULT_INLINE_WAIT_MS, MAX_SECRET_KV_ENTRIES, MAX_UPSTREAM_HEADERS,
    RESERVED_CONTROL_TOOL_NAMES, RequestId,
};
use utoipa::{
    Number,
    openapi::{
        KnownFormat, OpenApi, Ref, RefOr, SchemaFormat,
        schema::{
            AdditionalProperties, Object, ObjectBuilder, OneOfBuilder, Schema, SchemaType, Type,
        },
    },
};

type Schemas = BTreeMap<String, RefOr<Schema>>;
type SchemaResult<T = ()> = Result<T, &'static str>;

pub(super) fn complete(doc: &mut OpenApi) -> SchemaResult {
    let components = doc
        .components
        .as_mut()
        .ok_or("OpenAPI document must define components")?;
    let schemas = &mut components.schemas;
    for (name, schema) in schemas.iter_mut() {
        let variants = match schema {
            RefOr::T(Schema::OneOf(tagged)) => tagged.items.as_mut_slice(),
            RefOr::T(Schema::AllOf(combined)) => combined.items.as_mut_slice(),
            other => std::slice::from_mut(other),
        };
        for variant in variants {
            if let RefOr::T(Schema::Object(object)) = variant {
                field_bounds(name, object);
            }
        }
    }
    accounts(schemas)?;
    tools(schemas)?;
    profiles(schemas)?;
    Ok(())
}

// SQLite versions and revisions are non-negative signed 64-bit integers.
// Apply the exact i64::MAX ceiling to every non-negative int64 property so
// new counters (such as ExecutionDetail.revision or EventEnvelope.revision)
// never drift silently.
fn cap_nonneg_int64(schema: &mut RefOr<Schema>) {
    match schema {
        RefOr::T(Schema::Object(number))
            if matches!(
                number.format,
                Some(SchemaFormat::KnownFormat(KnownFormat::Int64))
            ) && (matches!(
                number.minimum,
                Some(Number::UInt(_)) | Some(Number::Int(0..))
            ) || matches!(number.minimum, Some(Number::Float(min)) if min >= 0.0))
                && number.maximum.is_none() =>
        {
            number.maximum = Some(Number::Int(i64::MAX as isize));
        }
        RefOr::T(Schema::OneOf(one_of)) => {
            for item in &mut one_of.items {
                cap_nonneg_int64(item);
            }
        }
        _ => {}
    }
}

fn field_bounds(name: &str, object: &mut Object) {
    for (field, property) in &mut object.properties {
        match (field.as_str(), property) {
            (
                "node_ids" | "pinned_node_ids" | "static_accounts" | "selected_upstreams",
                RefOr::T(Schema::Array(items)),
            ) => {
                items.unique_items = true;
            }
            ("slug", RefOr::T(Schema::Object(slug))) => {
                slug.pattern = Some("^[a-z0-9][a-z0-9_-]{0,63}$".into());
            }
            ("headers", RefOr::T(Schema::Object(headers))) if name == "UpstreamPutRequest" => {
                headers.max_properties = Some(MAX_UPSTREAM_HEADERS);
            }
            (_, other) => cap_nonneg_int64(other),
        }
    }
}

fn kind(object: &Object) -> Option<&str> {
    let RefOr::T(Schema::Object(tag)) = object.properties.get("kind")? else {
        return None;
    };
    let [value] = tag.enum_values.as_deref()? else {
        return None;
    };
    value.as_str()
}

fn strings(values: &[&str]) -> RefOr<Schema> {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .enum_values(Some(values.iter().copied()))
        .into()
}

fn object_mut<'a>(
    schemas: &'a mut Schemas,
    name: &str,
    err: &'static str,
) -> SchemaResult<&'a mut Object> {
    match schemas.get_mut(name) {
        Some(RefOr::T(Schema::Object(object))) => Ok(object),
        _ => Err(err),
    }
}

fn object_clone(schemas: &Schemas, name: &str, err: &'static str) -> SchemaResult<Object> {
    match schemas.get(name) {
        Some(RefOr::T(Schema::Object(object))) => Ok(object.clone()),
        _ => Err(err),
    }
}

fn one_of_mut<'a>(
    schemas: &'a mut Schemas,
    name: &str,
    err: &'static str,
) -> SchemaResult<&'a mut utoipa::openapi::OneOf> {
    match schemas.get_mut(name) {
        Some(RefOr::T(Schema::OneOf(one_of))) => Ok(one_of),
        _ => Err(err),
    }
}

fn variant_clone(
    schemas: &Schemas,
    name: &str,
    tag: &str,
    err: &'static str,
) -> SchemaResult<RefOr<Schema>> {
    let Some(RefOr::T(Schema::OneOf(variants))) = schemas.get(name) else {
        return Err(err);
    };
    variants
        .items
        .iter()
        .find(|item| matches!(item, RefOr::T(Schema::Object(object)) if kind(object) == Some(tag)))
        .cloned()
        .ok_or(err)
}

fn prop_object_mut<'a>(
    object: &'a mut Object,
    field: &str,
    err: &'static str,
) -> SchemaResult<&'a mut Object> {
    match object.properties.get_mut(field) {
        Some(RefOr::T(Schema::Object(prop))) => Ok(prop),
        _ => Err(err),
    }
}

fn accounts(schemas: &mut Schemas) -> SchemaResult {
    let secret = one_of_mut(
        schemas,
        "AccountSecretPayload",
        "expected oneOf AccountSecretPayload",
    )?;
    let mut found_kv = false;
    for variant in &mut secret.items {
        if let RefOr::T(Schema::Object(object)) = variant
            && kind(object) == Some("secret_kv")
        {
            let entries = prop_object_mut(
                object,
                "entries",
                "expected entries object on AccountSecretPayload.secret_kv",
            )?;
            entries.min_properties = Some(1);
            entries.max_properties = Some(MAX_SECRET_KV_ENTRIES);
            found_kv = true;
        }
    }
    if !found_kv {
        return Err("expected secret_kv variant on AccountSecretPayload");
    }

    let mut request = object_clone(schemas, "AccountPutRequest", "expected AccountPutRequest")?;
    let managed = variant_clone(
        schemas,
        "AccountTarget",
        "managed",
        "expected AccountTarget.managed",
    )?;
    let upstream = variant_clone(
        schemas,
        "AccountTarget",
        "upstream",
        "expected AccountTarget.upstream",
    )?;
    let http_auth = variant_clone(
        schemas,
        "AccountSecretPayload",
        "http_auth",
        "expected AccountSecretPayload.http_auth",
    )?;
    let mut external = request.clone();
    external.properties.insert("target".into(), upstream);
    external.properties.insert("secret".into(), http_auth);
    request.properties.insert("target".into(), managed);
    schemas.insert(
        "AccountPutRequest".into(),
        OneOfBuilder::new().item(request).item(external).into(),
    );

    // An upstream may only receive a shared HTTP credential.
    let mut pin = object_clone(schemas, "AccountPin", "expected AccountPin")?;
    pin.properties
        .insert("kind".into(), strings(&["http_auth"]));
    schemas.insert("UpstreamAccountPin".into(), pin.into());

    let discover = object_mut(
        schemas,
        "UpstreamDiscoverRequest",
        "expected UpstreamDiscoverRequest",
    )?;
    discover.properties.insert(
        "account".into(),
        Ref::from_schema_name("UpstreamAccountPin").into(),
    );

    let pins = one_of_mut(schemas, "ToolPins", "expected oneOf ToolPins")?;
    let mut found_upstream_pin = false;
    for variant in &mut pins.items {
        if let RefOr::T(Schema::Object(pin)) = variant
            && kind(pin) == Some("upstream")
        {
            pin.properties.insert(
                "account".into(),
                Ref::from_schema_name("UpstreamAccountPin").into(),
            );
            found_upstream_pin = true;
        }
    }
    if !found_upstream_pin {
        return Err("expected upstream variant on ToolPins");
    }
    Ok(())
}

fn tools(schemas: &mut Schemas) -> SchemaResult {
    let detail = object_mut(schemas, "ExecutionDetail", "expected ExecutionDetail")?;
    detail
        .properties
        .insert("request_id".into(), RequestId::canonical_schema());
    detail
        .properties
        .insert("invoke_kind".into(), strings(&["tool_test"]));
    detail.properties.insert(
        "preview_truncated".into(),
        ObjectBuilder::new()
            .schema_type(Type::Boolean)
            .enum_values(Some([false]))
            .into(),
    );
    schemas.remove("InvokeKind");

    // Both branches use the same Rust types. Only a managed candidate supplies
    // its own schema. Extract the upstream spec before expanding managed modes.
    let spec = one_of_mut(schemas, "ToolSpec", "expected oneOf ToolSpec")?;
    let mut upstream = None;
    for variant in std::mem::take(&mut spec.items) {
        let RefOr::T(Schema::Object(object)) = variant else {
            return Err("expected object variant in ToolSpec");
        };
        match kind(&object) {
            Some("command" | "script") => {
                let mut text = object.clone();
                text.properties.insert("io".into(), strings(&["text"]));
                let mut json = object;
                json.properties.insert("io".into(), strings(&["json"]));
                let Some(RefOr::T(Schema::Array(args))) = json.properties.get_mut("args") else {
                    return Err("expected args array on Command/Script ToolSpec");
                };
                args.max_items = Some(0);
                let max = prop_object_mut(
                    &mut json,
                    "max_output_bytes",
                    "expected max_output_bytes on Command/Script ToolSpec",
                )?;
                max.minimum = Some(Number::Int(1));
                spec.items.push(text.into());
                spec.items.push(json.into());
            }
            Some("ssh") => {
                for (required, excluded) in [
                    ("identity_file", "account_id"),
                    ("account_id", "identity_file"),
                ] {
                    let mut ssh = object.clone();
                    ssh.properties.remove(excluded);
                    ssh.required.push(required.into());
                    spec.items.push(ssh.into());
                }
            }
            Some("upstream_ref") => upstream = Some(object),
            _ => spec.items.push(object.into()),
        }
    }
    let upstream_spec = upstream.ok_or("expected upstream_ref variant in ToolSpec")?;

    let def = object_mut(schemas, "ToolDefinition", "expected ToolDefinition")?;
    def.properties.insert(
        "description".into(),
        ObjectBuilder::new()
            .schema_type(Type::String)
            .min_length(Some(1))
            .pattern(Some(r"[^\s\u0085]"))
            .into(),
    );
    let mut external = def.clone();
    external.properties.remove("input_schema");
    def.required
        .extend(["description".into(), "input_schema".into()]);
    def.properties.insert(
        "input_schema".into(),
        ObjectBuilder::new()
            .description(Some(
                "Draft 2020-12 object schema with local references only.",
            ))
            .property("type", strings(&["object"]))
            .required("type")
            .additional_properties(Some(ObjectBuilder::new().schema_type(SchemaType::AnyValue)))
            .into(),
    );

    let managed = variant_clone(
        schemas,
        "ToolCandidate",
        "managed",
        "expected ToolCandidate.managed",
    )?;
    let RefOr::T(Schema::Object(candidate)) = variant_clone(
        schemas,
        "ToolCandidate",
        "upstream",
        "expected ToolCandidate.upstream",
    )?
    else {
        return Err("expected object variant upstream in ToolCandidate");
    };
    let put = object_clone(schemas, "ToolPutRequest", "expected ToolPutRequest")?;
    let [anonymous, shared] = upstream_candidates(candidate, external, upstream_spec)?;
    let upstream = OneOfBuilder::new().item(anonymous).item(shared).into();

    // Stage only accepts pins of the same kind as the planned candidate.
    let mut candidates = OneOfBuilder::new();
    let mut stages = OneOfBuilder::new();
    for (tag, name, candidate) in [
        ("managed", "ManagedToolCandidate", managed),
        ("upstream", "UpstreamToolCandidate", upstream),
    ] {
        let pins = variant_clone(
            schemas,
            "ToolPins",
            tag,
            "expected matching ToolPins variant",
        )?;
        schemas.insert(name.into(), candidate);
        candidates = candidates.item(Ref::from_schema_name(name));
        let mut stage = put.clone();
        stage
            .properties
            .insert("candidate".into(), Ref::from_schema_name(name).into());
        stage.properties.insert("pins".into(), pins);
        stages = stages.item(stage);
    }
    schemas.insert("ToolCandidate".into(), candidates.into());
    schemas.insert("ToolPutRequest".into(), stages.into());
    Ok(())
}

// The shared mode needs both the authored ID and an account pin. Anonymous
// and caller-bound tools cannot include either field.
fn upstream_candidates(
    mut candidate: Object,
    mut def: Object,
    mut spec: Object,
) -> SchemaResult<[RefOr<Schema>; 2]> {
    let mut shared_spec = spec.clone();
    shared_spec
        .properties
        .insert("account_mode".into(), strings(&["shared_account"]));
    shared_spec.required.push("shared_account_id".into());
    let mut shared_def = def.clone();
    shared_def
        .properties
        .insert("spec".into(), shared_spec.into());
    let mut shared = candidate.clone();
    shared
        .properties
        .insert("definition".into(), shared_def.into());
    shared.properties.insert(
        "account".into(),
        Ref::from_schema_name("UpstreamAccountPin").into(),
    );
    shared.required.push("account".into());

    spec.properties.remove("shared_account_id");
    spec.properties
        .insert("account_mode".into(), strings(&["none", "caller_bound"]));
    def.properties.insert("spec".into(), spec.into());
    candidate.properties.insert("definition".into(), def.into());
    candidate.properties.remove("account");
    Ok([candidate.into(), shared.into()])
}

fn profiles(schemas: &mut Schemas) -> SchemaResult {
    let public_name_pattern = format!(
        r"^(?!(?:\.{{1,2}}|{})$)[a-zA-Z0-9._-]{{1,128}}$",
        RESERVED_CONTROL_TOOL_NAMES.join("|"),
    );

    let mut binding = object_clone(schemas, "PublicationBinding", "expected PublicationBinding")?;
    prop_object_mut(
        &mut binding,
        "public_name",
        "expected public_name on PublicationBinding",
    )?
    .pattern = Some(public_name_pattern.clone());
    prop_object_mut(
        &mut binding,
        "description_override",
        "expected description_override on PublicationBinding",
    )?
    .pattern = Some(r"[^\s\u0085]".into());
    prop_object_mut(
        &mut binding,
        "curated_featured",
        "expected curated_featured on PublicationBinding",
    )?
    .default = Some(false.into());
    let mut asynchronous = binding.clone();
    asynchronous
        .properties
        .insert("execution_mode".into(), strings(&["async"]));
    asynchronous.properties.remove("inline_wait_ms");
    binding
        .properties
        .insert("execution_mode".into(), strings(&["auto"]));
    prop_object_mut(
        &mut binding,
        "inline_wait_ms",
        "expected inline_wait_ms on PublicationBinding",
    )?
    .default = Some(DEFAULT_INLINE_WAIT_MS.into());
    schemas.insert(
        "PublicationBinding".into(),
        OneOfBuilder::new().item(binding).item(asynchronous).into(),
    );
    schemas.remove("ExecutionMode");

    let change = object_mut(schemas, "BindingChange", "expected BindingChange")?;
    prop_object_mut(
        change,
        "public_name",
        "expected public_name on BindingChange",
    )?
    .pattern = Some(public_name_pattern);

    let review = object_mut(schemas, "RevisionReview", "expected RevisionReview")?;
    prop_object_mut(
        review,
        "field_digests",
        "expected field_digests on RevisionReview",
    )?
    .additional_properties = Some(Box::new(AdditionalProperties::RefOr(
        ObjectBuilder::new()
            .schema_type(Type::String)
            .pattern(Some("^[0-9a-f]{64}$"))
            .into(),
    )));
    Ok(())
}
