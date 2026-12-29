use std::error::Error;

#[test]
fn openapi_is_opt_in_for_consumers() -> Result<(), Box<dyn Error>> {
    let manifest = include_str!("../Cargo.toml").parse::<toml::Table>()?;
    let features = &manifest["features"];
    assert_eq!(features["default"].as_array().map(Vec::len), Some(0));
    for dep in [
        "utoipa",
        "jsonschema-regex",
        "regex-automata",
        "regex-syntax",
    ] {
        assert_eq!(
            manifest["dependencies"][dep]["optional"].as_bool(),
            Some(true),
            "{dep} must remain optional"
        );
    }
    Ok(())
}

/// The component test normally builds with default features. Exercise the
/// schema-enabled integration tests as primary targets in the same offline cache.
#[cfg(not(any(feature = "openapi", feature = "schema-regex")))]
#[test]
fn openapi_contracts_pass_with_the_feature_enabled() -> Result<(), Box<dyn Error>> {
    let output = std::process::Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "test",
            "--offline",
            "--locked",
            "-p",
            "efferian-protocol",
            "--no-default-features",
            "--features",
            "openapi",
        ])
        .output()?;
    let stdout = String::from_utf8(output.stdout)?;
    assert!(
        output.status.success()
            && stdout.contains("test openapi_identifier_schemas_agree_with_parsers ... ok")
            && !stdout.contains(" ... ignored"),
        "Protocol openapi tests failed or skipped:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[cfg(not(any(feature = "openapi", feature = "schema-regex")))]
#[test]
fn schema_regex_passes_with_the_feature_enabled() -> Result<(), Box<dyn Error>> {
    let output = std::process::Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "test",
            "--offline",
            "--locked",
            "-p",
            "efferian-protocol",
            "--no-default-features",
            "--features",
            "schema-regex",
        ])
        .output()?;
    let stdout = String::from_utf8(output.stdout)?;
    assert!(
        output.status.success()
            && stdout.contains(
                "test schema_regex::tests::rejects_reverse_inner_prefix_flood_bypass_and_keeps_practical_patterns ... ok"
            )
            && !stdout.contains(" ... ignored"),
        "Protocol schema-regex tests failed or skipped:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
