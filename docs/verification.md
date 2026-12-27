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
| `make test-recovery` | Check the plan, prepare the Hub tests and run the disk-intensive recovery case separately. |

Every pull request and push to `main` launches two independent jobs with their own checkout, setup, doctor and Cargo target. Only `verify` is required. It waits for both jobs and accepts only two successful results. After a failure you can rerun just the failed jobs on the same revision. A new automatic PR run supersedes other automatic first attempts for that PR. Pushes and manual reruns have distinct concurrency groups. Queue order does not guarantee commit order.

## Reproduce a failure

The native logs give the component, Cargo target, test name and failure. For a single ordinary Rust test, copy the printed `make rerun case=PACKAGE/TARGET/FEATURES/EXACT_NAME` command. For a nested failure, start with the inner case and then rerun the enclosing check. Use the Cargo package name and the full test name including module paths. The target is `lib` for library unit tests, `bin:NAME` for a named binary or `test:NAME` for an integration target without `.rs`. For example, `test:lib` selects `tests/lib.rs`.

```sh
make rerun case=efferian-authz/test:cargo_gates/default/gate_crate_dag
make rerun case=efferian-platform/test:process_group/process/spawn_failure_is_returned_without_a_handle
make rerun case=efferian-protocol/test:identity/openapi/openapi_identifier_schemas_agree_with_parsers
```

The local rerun checks readiness with `make doctor`, builds the CLI for Hub tests and uses `flock` to serialize access to the checkout. It runs Cargo offline in the verified Rust image with DevKit's separate build and test thread limits. Sources and Cargo cache are read-only and `target/` is writable on disk. This keeps the checkout ready for normal DevKit commands. The rerun requires exactly one passing match and reports a partial result. For documentation tests use the component command. For the CLI shell scenario, SSH and recovery, use their dedicated Make targets above. An individual rerun never replaces either CI job.

## Test ownership

Add ordinary tests to the component that owns the behavior. DevKit discovers the component's default unit, integration and documentation tests during `check`. The `test` targets execute them and compare the passed and ignored counts from complete harnesses with discovery. Filtered child processes do not count as additional suites.

- Checks cover formatting and Clippy, dependency direction and actual per-application features, forbidden crates, unsafe code, tracked file hygiene, SQLite and OpenAPI. The line-count report is informational.
- Authz and Platform already run as prerequisites of `check`. Make visits each library test target once per invocation. Authz also runs the SQLite and OpenAPI integration targets as standalone gates. Those targets run again in their owning applications' complete suites.
- Protocol and Platform run their unit, integration and documentation tests with `openapi` and `process` respectively. New feature-specific tests belong alongside ordinary tests in the same component. Platform's default suite runs the workspace policy checks once, including Clippy for both optional features.
- The root Makefile names the tests that drive mandatory gates, optional suites and portable CLI apply in `EFFERIAN_REQUIRED_TESTS`. Update the corresponding entry when renaming one of these tests. Ordinary tests need no registration.
- The applications group and the full graph use the same end-to-end targets. DevKit checks the workspace snapshot after `check`, after the remaining library tests and at the end of `build` in the applications group. Recheck that contract and Cargo output when changing the pinned environment.
- Keep [the CI include](../scripts/ci/plan.mk) first in the Makefile. Project exports can otherwise change the environment seen by the plan check. Express required work as Make prerequisites that run independently of shell state. The plan checks ownership, component bindings, complete recipes and error propagation. Use `make ci-plan` to validate the graph without running it. When changing a command, update [the plan checks](../scripts/ci/plan.awk) and [their negative cases](../scripts/ci/plan.sh).
- Both groups and the separate recovery target reject dry runs (`-n`), touch mode (`-t`), query mode (`-q`) and ignored errors (`-i`). Keep the default `/bin/sh -c` for required targets. Global, target-specific and pattern-specific changes to `SHELL` or `.SHELLFLAGS` can skip a recipe even when its text is unchanged.
- Do not silently ignore tests. The default discovery count must match the named cases in [ssh_e2e.tests](../scripts/ci/ssh_e2e.tests) or [hub_cli.tests](../scripts/ci/hub_cli.tests). The corresponding current executable must list those exact ignored cases. The isolated run must pass each assigned case. Other components and nested optional suites allow no unassigned ignored tests. Add an execution path and verify it before adding a new exception.

The [Extended verification workflow](../.github/workflows/verification.yml) runs the full command and SQLite recovery in independent jobs on Mondays at 04:17 UTC on the default branch. Run it manually on the selected ref to check a release candidate. Confirm the recovery result for that revision. Locally, allow space for compilation plus at least 5 GiB free under `.artifacts/ci` after building. The database uses a fresh disk-backed directory mounted as `TMPDIR` in the offline image. The test binary runs against a read-only target. The runner removes the container and temporary directory on exit, including failure.

## Cold runs on GitHub Actions

[Seven attempts](https://github.com/Efferian/Efferian/actions/runs/52117815709) ran all three paths concurrently on revision `15ddc6a`, with fresh `ubuntu-24.04` runners and no shared Cargo target or dependency cache. This comparison used a branch push and full reruns. Each worker included checkout, setup and doctor. The split included a final job with the same decision as `verify`.

Times are seconds, shown as median (range). The first attempt starts at workflow creation and subsequent attempts at their own `run_started_at`. Initial queue ends when the first job starts. Result includes all queueing. Runner time sums the job durations for each path.

| Path | Initial queue | From first job | Result | Runner time |
| --- | ---: | ---: | ---: | ---: |
| Separate commands | 5 (2–5) | 513 (402–550) | 517 (404–555) | 513 (402–550) |
| Combined command | 4 (2–5) | 501 (407–538) | 506 (412–543) | 501 (407–538) |
| Two groups and verdict | 4 (2–5) | 336 (299–413) | 340 (303–415) | 627 (547–705) |

The split finished sooner than separate commands in six attempts and sooner than the combined command in all seven. Median latency fell by 34% and 33% respectively. The split used 22% more runner time than separate commands because each group prepares its environment and compiles shared dependencies.

The checks job took 331 seconds at the median. The first library test suite (Authz) started 282 seconds after the job began, 247 seconds after the start of `make ci-checks`. The slowest library suite was Authz's Cargo gates (19 seconds). Applications took 294 seconds. Compiling and discovering Hub tests took 72 seconds. The longest suites were Node (30 seconds), Hub (27 seconds) and isolated SSH (22 seconds).

All three paths matched on 437 passing default cases, four ignored cases, six empty doctest suites, three isolated SSH executions and the CLI shell scenario. A separate local comparison covered 44 OpenAPI and 35 process-feature cases. The recovery case has its own job.

In [the gate probe](https://github.com/Efferian/Efferian/actions/runs/52117815524/attempts/1), separate, combined and split runs first reported the error after 355, 249 and 31 seconds. In [a missing CLI probe](https://github.com/Efferian/Efferian/actions/runs/52114583789/attempts/1) on an earlier revision, the same paths named the failing Hub test after 477, 371 and 131 seconds. Both verdicts failed after the other group finished. On retry GitHub retained that group's success for the same commit. The retried group and verdict used 354 and 308 runner-seconds respectively.

[Follow-up checks](https://github.com/Efferian/Efferian/actions/runs/52124351812) confirmed parity after tightening the gate checks, exercised focused reruns and ran recovery. [Skipped and timed-out jobs](https://github.com/Efferian/Efferian/actions/runs/52124351854/attempts/1) both produced failing verdicts.

## Compare or rebalance

Use identical sources and runner classes with fresh targets. Compare separate `make check`, `make test`, `make build` steps, one `make check test build` step, and the two independent jobs with their final result. Include checkout, setup and doctor each time. Collect at least three cold runs of each variant. Record the median and range from creation to completion, initial queue, slowest suites and the sum of job durations. Use matching failing revisions to compare time to the first actionable error. Keep failed attempts separate. Never add nested Cargo durations to the enclosing job.

Revisit the split if two successive windows of ten comparable PRs show a 20% increase in median latency or one group takes over 1.5 times as long as the other. Check queue, setup, compilation and execution separately before moving work. Compare test identities by package, target, features, name and mode, including ignored cases and external checks. Timing is a diagnostic signal.

To roll back, keep the events, permissions and pinned preparation steps. Replace the three CI jobs with one job named `verify` running setup, doctor and `make check test build`. Keep the separate recovery check. Branch protection needs no change.
