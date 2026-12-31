//! Express the cross-field constraints that the OpenAPI derive cannot infer
//! from the shared catalog types.

use std::collections::BTreeMap;

use efferian_protocol::{
    DEFAULT_INLINE_WAIT_MS, MAX_SECRET_KV_ENTRIES, MAX_UPSTREAM_HEADERS,
    RESERVED_CONTROL_TOOL_NAMES, RequestId,
};
use utoipa::{
    Number,
    openapi::{
        OpenApi, Ref, RefOr,
        schema::{Object, ObjectBuilder, OneOfBuilder, Schema, SchemaType, Type},
    },
};

type Schemas = BTreeMap<String, RefOr<Schema>>;

pub(super) fn complete(doc: &mut OpenApi) {
    let Some(components) = &mut doc.components else {
        return;
    };
    let schemas = &mut components.schemas;
    for (name, schema) in schemas.iter_mut() {
        let variants = match schema {
            RefOr::T(Schema::OneOf(tagged)) => tagged.items.as_mut_slice(),
            other => std::slice::from_mut(other),
        };
        for variant in variants {
            if let RefOr::T(Schema::Object(object)) = variant {
                field_bounds(name, object);
            }
        }
    }
    accounts(schemas);
    tools(schemas);
    profiles(schemas);
}

// SQLite versions are positive, signed 64-bit integers. Supply the exact
// maximum here because converting it through a floating-point literal rounds up.
fn field_bounds(name: &str, object: &mut Object) {
    for (field, property) in &mut object.properties {
        match (field.as_str(), property) {
            (
                "node_ids" | "pinned_node_ids" | "static_accounts" | "selected_upstreams",
                RefOr::T(Schema::Array(items)),
            ) => {
                items.unique_items = true;
            }
            (
                "secret_version" | "tool_version" | "last_version" | "credential_version"
                | "config_version" | "proposed_version" | "access_revision",
                RefOr::T(Schema::Object(number)),
            ) => {
                number.maximum = Some(Number::Int(i64::MAX as isize));
            }
            ("version", RefOr::T(Schema::Object(number)))
                if matches!(name, "ProfileEdition" | "PublishResponse") =>
            {
                number.maximum = Some(Number::Int(i64::MAX as isize));
            }
            ("slug", RefOr::T(Schema::Object(slug))) => {
                slug.pattern = Some("^[a-z0-9][a-z0-9_-]{0,63}$".into());
            }
            ("headers", RefOr::T(Schema::Object(headers))) if name == "UpstreamPutRequest" => {
                headers.max_properties = Some(MAX_UPSTREAM_HEADERS);
            }
            _ => {}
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

fn accounts(schemas: &mut Schemas) {
    if let Some(RefOr::T(Schema::OneOf(secret))) = schemas.get_mut("AccountSecretPayload") {
        for variant in &mut secret.items {
            if let RefOr::T(Schema::Object(object)) = variant
                && kind(object) == Some("secret_kv")
                && let Some(RefOr::T(Schema::Object(entries))) =
                    object.properties.get_mut("entries")
            {
                entries.min_properties = Some(1);
                entries.max_properties = Some(MAX_SECRET_KV_ENTRIES);
            }
        }
    }
    if let (
        Some(RefOr::T(Schema::Object(mut request))),
        Some(managed),
        Some(upstream),
        Some(secret),
    ) = (
        schemas.get("AccountPutRequest").cloned(),
        variant(schemas, "AccountTarget", "managed"),
        variant(schemas, "AccountTarget", "upstream"),
        variant(schemas, "AccountSecretPayload", "http_auth"),
    ) {
        let mut external = request.clone();
        external.properties.insert("target".into(), upstream);
        external.properties.insert("secret".into(), secret);
        request.properties.insert("target".into(), managed);
        schemas.insert(
            "AccountPutRequest".into(),
            OneOfBuilder::new().item(request).item(external).into(),
        );
    }
    // An upstream may only receive a shared HTTP credential.
    if let Some(RefOr::T(Schema::Object(mut pin))) = schemas.get("AccountPin").cloned() {
        pin.properties
            .insert("kind".into(), strings(&["http_auth"]));
        schemas.insert("UpstreamAccountPin".into(), pin.into());
    }
    if let Some(RefOr::T(Schema::Object(request))) = schemas.get_mut("UpstreamDiscoverRequest") {
        request.properties.insert(
            "account".into(),
            Ref::from_schema_name("UpstreamAccountPin").into(),
        );
    }
    if let Some(RefOr::T(Schema::OneOf(pins))) = schemas.get_mut("ToolPins") {
        for variant in &mut pins.items {
            if let RefOr::T(Schema::Object(pin)) = variant
                && kind(pin) == Some("upstream")
            {
                pin.properties.insert(
                    "account".into(),
                    Ref::from_schema_name("UpstreamAccountPin").into(),
                );
            }
        }
    }
}

fn tools(schemas: &mut Schemas) {
    if let Some(RefOr::T(Schema::Object(detail))) = schemas.get_mut("ExecutionDetail") {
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
    }
    schemas.remove("InvokeKind");

    // Both branches use the same Rust types. Only a managed candidate supplies
    // its own schema. Extract the upstream spec before expanding managed modes.
    let Some(RefOr::T(Schema::OneOf(spec))) = schemas.get_mut("ToolSpec") else {
        return;
    };
    let mut upstream = None;
    for variant in std::mem::take(&mut spec.items) {
        let RefOr::T(Schema::Object(object)) = variant else {
            continue;
        };
        match kind(&object) {
            Some("command" | "script") => {
                let mut text = object.clone();
                text.properties.insert("io".into(), strings(&["text"]));
                let mut json = object;
                json.properties.insert("io".into(), strings(&["json"]));
                if let Some(RefOr::T(Schema::Array(args))) = json.properties.get_mut("args") {
                    args.max_items = Some(0);
                }
                if let Some(RefOr::T(Schema::Object(max))) =
                    json.properties.get_mut("max_output_bytes")
                {
                    max.minimum = Some(Number::Int(1));
                }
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

    let Some(RefOr::T(Schema::Object(def))) = schemas.get_mut("ToolDefinition") else {
        return;
    };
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
    let (
        Some(spec),
        Some(managed),
        Some(RefOr::T(Schema::Object(candidate))),
        Some(RefOr::T(Schema::Object(put))),
    ) = (
        upstream,
        variant(schemas, "ToolCandidate", "managed"),
        variant(schemas, "ToolCandidate", "upstream"),
        schemas.get("ToolPutRequest").cloned(),
    )
    else {
        return;
    };
    let [anonymous, shared] = upstream_candidates(candidate, external, spec);
    let upstream = OneOfBuilder::new().item(anonymous).item(shared).into();
    // Stage only accepts pins of the same kind as the planned candidate.
    let mut candidates = OneOfBuilder::new();
    let mut stages = OneOfBuilder::new();
    for (tag, name, candidate) in [
        ("managed", "ManagedToolCandidate", managed),
        ("upstream", "UpstreamToolCandidate", upstream),
    ] {
        let Some(pins) = variant(schemas, "ToolPins", tag) else {
            return;
        };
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
}

// The shared mode needs both the authored ID and an account pin. Anonymous
// and caller-bound tools cannot include either field.
fn upstream_candidates(
    mut candidate: Object,
    mut def: Object,
    mut spec: Object,
) -> [RefOr<Schema>; 2] {
    if let Some(RefOr::T(Schema::Object(name))) = spec.properties.get_mut("upstream_tool_name") {
        name.pattern = Some(r"^(?!\.{1,2}$)[a-zA-Z0-9._-]+$".into());
    }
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
    [candidate.into(), shared.into()]
}

fn variant(schemas: &Schemas, name: &str, tag: &str) -> Option<RefOr<Schema>> {
    let RefOr::T(Schema::OneOf(variants)) = schemas.get(name)? else {
        return None;
    };
    variants
        .items
        .iter()
        .find(|item| {
            matches!(item,
                RefOr::T(Schema::Object(object)) if kind(object) == Some(tag)
            )
        })
        .cloned()
}

fn profiles(schemas: &mut Schemas) {
    if let Some(RefOr::T(Schema::Object(mut binding))) = schemas.get("PublicationBinding").cloned()
    {
        if let Some(RefOr::T(Schema::Object(name))) = binding.properties.get_mut("public_name") {
            name.pattern = Some(format!(
                r"^(?!(?:\.{{1,2}}|{})$)[a-zA-Z0-9._-]{{1,128}}$",
                RESERVED_CONTROL_TOOL_NAMES.join("|"),
            ));
        }
        if let Some(RefOr::T(Schema::Object(text))) =
            binding.properties.get_mut("description_override")
        {
            text.pattern = Some(r"[^\s\u0085]".into());
        }
        if let Some(RefOr::T(Schema::Object(featured))) =
            binding.properties.get_mut("curated_featured")
        {
            featured.default = Some(false.into());
        }
        let mut asynchronous = binding.clone();
        asynchronous
            .properties
            .insert("execution_mode".into(), strings(&["async"]));
        asynchronous.properties.remove("inline_wait_ms");
        binding
            .properties
            .insert("execution_mode".into(), strings(&["auto"]));
        if let Some(RefOr::T(Schema::Object(wait))) = binding.properties.get_mut("inline_wait_ms") {
            wait.default = Some(DEFAULT_INLINE_WAIT_MS.into());
        }
        schemas.insert(
            "PublicationBinding".into(),
            OneOfBuilder::new().item(binding).item(asynchronous).into(),
        );
        schemas.remove("ExecutionMode");
    }
    // A caller can create an absent name or name both the existing profile and
    // its last edition. Neither ID is meaningful without its counterpart.
    let Some(RefOr::T(Schema::Object(publication))) = schemas.get("Publication") else {
        return;
    };
    let mut alternatives = OneOfBuilder::new();
    for (profile, base) in [("create_if_absent", "absent"), ("existing", "edition")] {
        let (Some(target), Some(expected)) = (
            variant(schemas, "ProfileTarget", profile),
            variant(schemas, "EditionBase", base),
        ) else {
            return;
        };
        let mut branch = publication.clone();
        branch.properties.insert("profile".into(), target);
        branch.properties.insert("base".into(), expected);
        alternatives = alternatives.item(branch);
    }
    schemas.insert("Publication".into(), alternatives.into());
    schemas.remove("ProfileTarget");
    schemas.remove("EditionBase");
}
