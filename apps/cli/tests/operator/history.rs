use super::*;
use efferian_protocol::HistoryId;

#[test]
fn incompatible_config_is_rejected_without_writing_or_connecting() -> TestResult {
    let harness = Harness::new()?;
    let hub = harness.hub_url()?;
    let config = harness.directory.join("config.toml");
    let token = credential_path(&harness.directory, "default")?;
    let valid = fs::read_to_string(&config)?;
    let history_line = format!("history_id = '{}'\n", harness.history_id);
    for contents in [
        valid.replace("version = 2\n", ""),
        valid.replace("version = 2", "version = 1"),
        valid.replace("version = 2", "version = 3"),
        valid.replace(&history_line, ""),
        valid.replace(&history_line, "history_id = 'invalid'\n"),
        format!(
            "version = 2\ncurrent_context = 'default'\n[contexts]\ndefault = ['{}','{}','{}','{}','foo','foo',false]\n",
            hub,
            harness.hub_id,
            harness.history_id,
            token
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("invalid token filename")?
        ),
        String::new(),
    ] {
        fs::write(&config, &contents)?;
        for args in [
            &["status"][..],
            &[
                "auth",
                "login",
                "--hub",
                &hub,
                "--token-stdin",
                "--accept-history-change",
            ],
            &["context", "set-profile", "chosen"],
        ] {
            let (output, requests) =
                harness.run_with_input(args, vec![], b"replacement-test-token\n")?;
            assert!(!output.status.success());
            let message = stderr(&output);
            assert!(
                message.contains("config.toml") && message.contains("version = 2"),
                "{message}"
            );
            assert!(requests.is_empty());
        }
        assert_eq!(fs::read_to_string(&config)?, contents);
        assert_eq!(fs::read(&token)?, b"cli-test-bearer");
        assert_eq!(fs::read_dir(&harness.directory)?.count(), 2);
    }
    Ok(())
}

#[test]
fn login_requires_an_explicit_history_change_and_always_the_same_hub() -> TestResult {
    let harness = Harness::new()?;
    let hub = harness.hub_url()?;
    let config = harness.directory.join("config.toml");
    let saved = fs::read(&config)?;
    let token_path = credential_path(&harness.directory, "default")?;
    let updated = HistoryId::new();
    let token = b"replacement-test-token\n";
    let args = [
        "auth",
        "login",
        "--hub",
        &hub,
        "--token-stdin",
        "-o",
        "json",
    ];
    let accept = [args.as_slice(), &["--accept-history-change"]].concat();

    let (output, requests) =
        harness.run_with_input(&args, vec![Reply::info(harness.hub_id, updated)?], token)?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--accept-history-change"));
    assert_eq!(requests.len(), 1);
    assert_eq!(authorization(&requests[0]), None);

    for info in [
        Reply::info(HubId::new(), updated)?,
        Reply::json(
            "200 OK",
            &json!({"hub_id":harness.hub_id,"version":"0.1.0"}),
        )?,
        Reply::json(
            "200 OK",
            &json!({
                "hub_id": harness.hub_id, "history_id": updated, "contract_version": 1, "version": "0.1.0"
            }),
        )?,
    ] {
        let (output, requests) = harness.run_with_input(&accept, vec![info], token)?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        assert_eq!(authorization(&requests[0]), None);
        assert_eq!(fs::read(&config)?, saved);
        assert_eq!(fs::read(&token_path)?, b"cli-test-bearer");
        assert!(!stderr(&output).contains("replacement-test-token"));
    }
    let (output, requests) = harness.run_with_input(
        &accept,
        vec![
            Reply::info(harness.hub_id, updated)?,
            Reply::json("200 OK", &member("verified"))?,
        ],
        token,
    )?;
    require_success(&output)?;
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].headers["x-efferian-history"],
        updated.to_string()
    );
    let summary = output_json(&output)?;
    assert_eq!(summary["hub_id"], json!(harness.hub_id));
    assert_eq!(summary["history_id"], json!(updated));
    assert_eq!(summary["default_profile"], "default-profile");
    assert!(!token_path.exists());
    assert_eq!(
        fs::read(credential_path(&harness.directory, "default")?)?,
        b"replacement-test-token"
    );
    Ok(())
}

#[test]
fn a_history_change_between_info_and_me_cannot_be_accepted_implicitly() -> TestResult {
    let harness = Harness::new()?;
    let config = harness.directory.join("config.toml");
    let saved = fs::read(&config)?;
    let confirmed = HistoryId::new();
    let problem = ProblemDetails::new(409, "history_changed", "Conflict", false, TraceId::new());
    let (output, requests) = harness.run_with_input(
        &[
            "auth",
            "login",
            "--hub",
            &harness.hub_url()?,
            "--token-stdin",
            "--accept-history-change",
        ],
        vec![
            Reply::info(harness.hub_id, confirmed)?,
            Reply::problem("409 Conflict", &problem)?,
        ],
        b"replacement-test-token\n",
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("history_changed"));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url.path(), "/v1/me");
    assert_eq!(
        requests[1].headers["x-efferian-history"],
        confirmed.to_string()
    );
    assert_eq!(fs::read(&config)?, saved);
    assert_eq!(fs::read_dir(&harness.directory)?.count(), 2);
    Ok(())
}

#[test]
fn a_delayed_login_cannot_replace_the_new_history_or_leave_an_extra_credential() -> TestResult {
    let harness = Arc::new(Harness::new()?);
    let concurrent = Arc::clone(&harness);
    let hub = harness.hub_url()?;
    let updated = HistoryId::new();
    let info = Reply::info(harness.hub_id, updated)?;
    let new_identity = Reply::json("200 OK", &member("updated"))?;
    // Deliver the old, successful /me response only after the other login has committed.
    let delayed = Reply::json("200 OK", &member("prior"))?.before_write(move || {
        let (output, _) = concurrent
            .run_with_input(
                &[
                    "auth",
                    "login",
                    "--hub",
                    &hub,
                    "--token-stdin",
                    "--accept-history-change",
                ],
                vec![info, new_identity],
                b"replacement-test-token\n",
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
        require_success(&output)
    });
    let (output, requests) = harness.run_with_input(
        &[
            "auth",
            "login",
            "--hub",
            &harness.hub_url()?,
            "--token-stdin",
            "--accept-history-change",
        ],
        vec![harness.info()?, delayed],
        b"superseded-test-token\n",
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("context trust changed"));
    assert_eq!(
        requests[1].headers["x-efferian-history"],
        harness.history_id.to_string()
    );
    let context: toml::Value =
        toml::from_str(&fs::read_to_string(harness.directory.join("config.toml"))?)?;
    assert_eq!(
        context["contexts"]["default"]["history_id"].as_str(),
        Some(updated.to_string().as_str())
    );
    assert_eq!(
        fs::read(credential_path(&harness.directory, "default")?)?,
        b"replacement-test-token"
    );
    // Only the config, its writer lock and the new token remain.
    assert_eq!(fs::read_dir(&harness.directory)?.count(), 3);
    Ok(())
}

#[test]
fn accepting_a_history_change_does_not_authorize_an_https_downgrade() -> TestResult {
    let harness = Harness::new()?;
    let config = harness.directory.join("config.toml");
    let saved = fs::read_to_string(&config)?.replace("http://", "https://");
    fs::write(&config, &saved)?;
    let (output, requests) = harness.run_with_input(
        &[
            "auth",
            "login",
            "--hub",
            &harness.hub_url()?,
            "--token-stdin",
            "--accept-history-change",
        ],
        vec![],
        b"replacement-test-token\n",
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--allow-insecure-http"));
    assert!(requests.is_empty());
    assert_eq!(fs::read_to_string(&config)?, saved);
    Ok(())
}

#[test]
fn login_creates_version_two_from_an_absent_file_and_stale_mutations_do_not_repin() -> TestResult {
    let harness = Harness::new()?;
    let config = harness.directory.join("config.toml");
    fs::remove_file(credential_path(&harness.directory, "default")?)?;
    fs::remove_file(&config)?;
    let (output, _) = harness.run_with_input(
        &[
            "auth",
            "login",
            "--hub",
            &harness.hub_url()?,
            "--token-stdin",
        ],
        vec![harness.info()?, Reply::json("200 OK", &member("verified"))?],
        b"fresh-test-token\n",
    )?;
    require_success(&output)?;
    let saved = fs::read_to_string(&config)?;
    let parsed: toml::Value = toml::from_str(&saved)?;
    assert_eq!(parsed["version"].as_integer(), Some(2));
    assert_eq!(
        parsed["contexts"]["default"]["history_id"].as_str(),
        Some(harness.history_id.to_string().as_str())
    );

    for reply in [
        Reply::info(HubId::new(), harness.history_id)?,
        Reply::info(harness.hub_id, HistoryId::new())?,
        Reply::json(
            "200 OK",
            &json!({"hub_id":harness.hub_id,"version":"0.1.0"}),
        )?,
    ] {
        let (output, requests) = harness.run(&["node", "enroll", "runner"], vec![reply])?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/v1/info");
        assert_eq!(authorization(&requests[0]), None);
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read_to_string(&config)?, saved);
    }
    Ok(())
}

#[test]
fn login_never_overwrites_a_concurrent_trust_edit_or_removal() -> TestResult {
    let harness = Harness::new()?;
    let hub = harness.hub_url()?;
    let config = harness.directory.join("config.toml");
    let prior = fs::read_to_string(&config)?;
    let token = credential_path(&harness.directory, "default")?;
    let replaced_token_file = prior
        .lines()
        .find_map(|line| {
            line.strip_prefix("token_file = '")
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .ok_or("missing token_file")?
        .to_owned();
    for updated in [
        prior.replace(&hub, &format!("{hub}/proxy")),
        prior.replace(&harness.hub_id.to_string(), &HubId::new().to_string()),
        prior.replace(
            &replaced_token_file,
            "tok-01900000-0000-7000-8000-000000000001.secret",
        ),
        format!("{prior}ca_cert_pem = 'changed'\n"),
        format!("{prior}allow_insecure_http = true\n"),
        "version = 2\n".to_owned(),
    ] {
        fs::write(&config, &prior)?;
        let path = config.clone();
        let other_writer = updated.clone();
        let delayed = Reply::json("200 OK", &member("prior"))?
            .before_write(move || fs::write(path, other_writer));
        let (output, _) = harness.run_with_input(
            &[
                "auth",
                "login",
                "--hub",
                &hub,
                "--token-stdin",
                "--accept-history-change",
            ],
            vec![harness.info()?, delayed],
            b"superseded-test-token\n",
        )?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains("context trust changed"));
        assert_eq!(fs::read_to_string(&config)?, updated);
        assert_eq!(fs::read(&token)?, b"cli-test-bearer");
        assert_eq!(fs::read_dir(&harness.directory)?.count(), 3);
    }
    Ok(())
}
