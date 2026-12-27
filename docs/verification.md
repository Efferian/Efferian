# Verification

From the repository root, run `make setup` online and `make doctor`. Run the following commands offline, one at a time per checkout. A single `make check test build` shares prerequisites across all three goals and is the independent full check.

| Command | Work |
| --- | --- |
| `make ci-checks` | Scan tracked files first, run the full `check`, then finish the library tests. |
| `make ci-applications` | Test CLI, Hub and Node, run both end-to-end checks and build each application separately. |
| `make ci-plan` | Compare the expanded Make rules with the registered components, required gates and full goals, without compiling. |
| `make test app=hub` | Build the CLI and run Hub tests, including portable apply against two Hub instances. |
| `make test package=efferian-platform` | Test Platform with its default features and the nested process suite. |
| `make e2e_cli_hub` | Run the CLI against a local Hub in the offline Rust environment. |
| `make test_ssh_e2e` | Prepare both production binaries and run all three Node integration cases in the offline OpenSSH image. |
| `make test-recovery` | Prepare the Hub tests and run the disk-intensive recovery case separately. |

Every pull request and push to `main` launches two independent jobs with their own checkout, setup, doctor and Cargo target. Only `verify` is required. It waits for both jobs and accepts only two successful results. After a failure you can rerun just the failed jobs on the same revision. A new automatic PR run supersedes other automatic first attempts for that PR. Pushes and manual reruns have distinct concurrency groups. Queue order does not guarantee commit order.

## Reproduce a failure

The native logs give the component, Cargo target, test name and failure. Start with the narrowest relevant command. For a single ordinary Rust test, use `make rerun case=PACKAGE/TARGET/FEATURES/EXACT_NAME`. Use the Cargo package name, `lib`, `bin` or the integration target name without `.rs`, and the full test name including module paths.

```sh
make rerun case=efferian-authz/cargo_gates/default/gate_crate_dag
make rerun case=efferian-platform/process_group/process/spawn_failure_is_returned_without_a_handle
make rerun case=efferian-protocol/identity/openapi/openapi_identifier_schemas_agree_with_parsers
```

This local command grants the pinned Rust container write access to use the checkout's disk-backed target. Use it on trusted code. It stays offline, builds the CLI for Hub tests and requires exactly one passing match. It reports a partial result. For documentation tests use the component command. For the CLI shell scenario, SSH and recovery, use their dedicated Make targets above. An individual rerun never replaces either CI job.

## Test ownership

Add ordinary tests to the component that owns the behavior. DevKit discovers and executes the component's default unit, integration and documentation tests. A discovery line in `check` only proves that Cargo could list tests. `test` executes them.

- Checks cover formatting and Clippy, dependency direction and actual per-application features, forbidden crates, unsafe code, tracked file hygiene, SQLite and OpenAPI. The line-count report is informational.
- Authz and Platform already run as prerequisites of `check`. Make visits each library test target once per invocation. Authz also runs the SQLite and OpenAPI integration targets as standalone gates. Those targets run again in their owning applications' complete suites. Protocol exercises the opt-in `openapi` tests. Platform exercises `process` and lints both optional feature sets.
- The applications group and the full graph use the same end-to-end targets. The groups finish with DevKit's aggregate snapshot checks in `check` and `build`. The independent full run additionally executes the `test` snapshot. Recheck that contract and Cargo output when changing the pinned environment.
- Do not silently ignore tests. The default discovery count must match the named cases in [ssh_e2e.tests](../scripts/ci/ssh_e2e.tests) or [hub_cli.tests](../scripts/ci/hub_cli.tests). The corresponding current executable must list those exact ignored cases. The isolated run must pass each assigned case. Other components and nested optional suites allow no unassigned ignored tests. Add an execution path and verify it before adding a new exception.

The [Extended verification workflow](../.github/workflows/verification.yml) runs the full command and SQLite recovery in independent jobs on Mondays at 04:17 UTC on the default branch. Run it manually on the selected ref to check a release candidate. Confirm the recovery result for that revision. Locally, allow space for compilation plus at least 5 GiB free under `.artifacts/ci` after building. The database uses a fresh disk-backed directory mounted as `TMPDIR` in the offline image. The test binary runs against a read-only target. The runner removes the container and temporary directory on exit, including failure.

## Compare or rebalance

Use identical sources and runner classes with fresh targets. Compare separate `make check`, `make test`, `make build` steps, one `make check test build` step, and the two independent jobs with their final result. Include checkout, setup and doctor each time. Collect at least three cold runs of each variant. Record the median and range from creation to completion, initial queue, slowest suites and the sum of job durations. Use matching failing revisions to compare time to the first actionable error. Keep failed attempts separate. Never add nested Cargo durations to the enclosing job.

Revisit the split if two successive windows of ten comparable PRs show a 20% increase in median latency or one group takes over 1.5 times as long as the other. Check queue, setup, compilation and execution separately before moving work. Compare test identities by package, target, features, name and mode, including ignored cases and external checks. Timing is a diagnostic signal.

To roll back, keep the events, permissions and pinned preparation steps. Replace the three CI jobs with one job named `verify` running setup, doctor and `make check test build`. Keep the separate recovery check. Branch protection needs no change.
