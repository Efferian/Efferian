# Verification

From the repository root, run `make setup` online and `make doctor`. Run the following commands offline, one at a time per checkout. A single `make check test build` shares prerequisites across all three goals and is the independent full check.

| Command | Work |
| --- | --- |
| `make ci-checks` | Scan tracked files first, run the full `check`, then finish the library tests. |
| `make ci-applications` | Test CLI, Hub and Node, run both end-to-end checks and build each application separately. |
| `make ci-plan` | Compare the expanded Make rules with the registered components, required gates and full goals, without compiling. |
| `make test app=hub` | Run the Hub unit, integration and documentation tests. |
| `make test package=efferian-platform` | Test Platform with its default features and the nested process suite. |
| `make e2e_cli_hub` | Build CLI, Hub and Node and check installation history in the offline Rust environment. |
| `make test_ssh_e2e` | Build CLI, Hub and Node and run all assigned Node cases, including the local service and two-Node walkthroughs, in the offline OpenSSH and Python image. The same run checks mixed deployments, loopback upstream discovery, concurrent profile publication, recovery from lost replies and reading archived editions. |
| `make test-recovery` | Check the plan, prepare the Hub tests and run the disk-intensive recovery case separately. |

Every pull request and push to `main` launches two independent jobs with their own checkout, setup, doctor and Cargo target. Only `verify` is required. It waits for both jobs and accepts only two successful results. After a failure you can rerun just the failed jobs on the same revision. A new automatic PR run supersedes other automatic first attempts for that PR. Pushes and manual reruns have distinct concurrency groups. Queue order does not guarantee commit order.

## Reproduce a failure

The native logs give the component, Cargo target, test name and failure. For a single ordinary Rust test, copy the printed `make rerun case=PACKAGE/TARGET/FEATURES/EXACT_NAME` command. For a nested failure, start with the inner case and then rerun the enclosing check. Use the Cargo package name and the full test name including module paths. The target is `lib` for library unit tests, `bin:NAME` for a named binary or `test:NAME` for an integration target without `.rs`. For example, `test:lib` selects `tests/lib.rs`.

```sh
make rerun case=efferian-authz/test:cargo_gates/default/gate_crate_dag
make rerun case=efferian-cli/bin:efferian/default/events::tests::flush_failure_preserves_the_previous_position_and_retry_budget
make rerun case=efferian-platform/test:process_group/process/spawn_failure_is_returned_without_a_handle
make rerun case=efferian-protocol/test:identity/openapi/openapi_identifier_schemas_agree_with_parsers
```

The local rerun checks readiness with `make doctor` and uses `flock` to serialize access to the checkout. It runs Cargo offline in the verified Rust image with DevKit's separate build and test thread limits. Sources and Cargo cache are read-only and `target/` is writable on disk. This keeps the checkout ready for normal DevKit commands. The rerun requires exactly one passing match and reports a partial result. For documentation tests use the component command. For the CLI shell scenario, SSH and recovery, use their dedicated Make targets above. An individual rerun never replaces either CI job.

## Test ownership

Add ordinary tests to the component that owns the behavior. DevKit discovers the component's default unit, integration and documentation tests during `check`. The `test` targets execute them and compare the passed and ignored counts from complete harnesses with discovery. Filtered child processes do not count as additional suites.

- Checks cover formatting and Clippy, dependency direction and actual per-application features, forbidden crates, unsafe code, tracked file hygiene, SQLite and OpenAPI. The line-count report is informational.
- Authz and Platform already run as prerequisites of `check`. Make visits each library test target once per invocation. Authz also runs the SQLite and OpenAPI integration targets as standalone gates. Those targets run again in their owning applications' complete suites.
- Protocol and Platform run their opt-in suites with `openapi`, `schema-regex`, and `process` respectively. New feature-specific tests belong alongside ordinary tests in the same component. Platform's default suite runs the workspace policy checks once, including Clippy for all optional library features.
- The root Makefile names the tests that drive mandatory gates and optional suites in `EFFERIAN_REQUIRED_TESTS`. Update the corresponding entry when renaming one of these tests. Ordinary tests need no registration.
- The applications group and the full graph use the same end-to-end targets. DevKit checks the workspace snapshot after `check`, after the remaining library tests and at the end of `build` in the applications group. Recheck that contract and Cargo output when changing the pinned environment.
- Keep [the CI include](../scripts/ci/plan.mk) first in the Makefile. Project exports can otherwise change the environment seen by the plan check. Express required work as Make prerequisites that run independently of shell state. The plan checks ownership, component bindings, complete recipes and error propagation. Use `make ci-plan` to validate the graph without running it. When changing a command, update [the plan checks](../scripts/ci/plan.awk) and [their negative cases](../scripts/ci/plan.sh).
- Both groups and the separate recovery target reject dry runs (`-n`), touch mode (`-t`), query mode (`-q`) and ignored errors (`-i`). Keep the default `/bin/sh -c` for required targets. Global, target-specific and pattern-specific changes to `SHELL` or `.SHELLFLAGS` can skip a recipe even when its text is unchanged.
- Do not silently ignore tests. The default discovery count must match the named cases in [ssh_e2e.tests](../scripts/ci/ssh_e2e.tests) or [hub_cli.tests](../scripts/ci/hub_cli.tests). The corresponding current executable must list those exact ignored cases. The isolated run must pass each assigned case. Other components and nested optional suites allow no unassigned ignored tests. Add an execution path and verify it before adding a new exception.

The [Extended verification workflow](../.github/workflows/verification.yml) runs the full command and SQLite recovery in independent jobs on Mondays at 04:17 UTC on the default branch. Run it manually on the selected ref to check a release candidate. Confirm the recovery result for that revision. Locally, allow space for compilation plus at least 5 GiB free under `.artifacts/ci` after building. The database uses a fresh disk-backed directory mounted as `TMPDIR` in the offline image. The test binary runs against a read-only target. The runner removes the container and temporary directory on exit, including failure.

## Cold runs on GitHub Actions

[Fourteen attempts](https://github.com/Efferian/Efferian/actions/runs/52172231202) compared three paths concurrently on `f7c598d` using fresh `ubuntu-24.04` runners. A branch push and full reruns included checkout, setup and doctor. Each worker had its own target and dependency cache. The split used the same decision rule as `verify`. Recovery ran separately.

Times are seconds, shown as median (range). The first attempt starts at workflow creation and later attempts at their own `run_started_at`. Initial queue ends when the first job for a path starts. Result includes all queueing. Runner time sums the jobs on that path.

| Path | Initial queue | From first job | Result | Runner time |
| --- | ---: | ---: | ---: | ---: |
| Separate commands | 4 (3–5) | 434.5 (357–495) | 438.5 (362–499) | 434.5 (357–495) |
| Combined command | 4 (3–5) | 416 (345–513) | 419.5 (349–517) | 416 (345–513) |
| Two groups and verdict | 4 (3–5) | 355.5 (277–394) | 359 (281–399) | 590 (492–668) |

The split finished sooner than separate commands in 12 of 14 attempts and sooner than the combined command in 10. Median latency fell 18.1% and 14.4% respectively. For attempts 1–7 the medians were 440, 426 and 377 seconds in table order. The gain against separate commands fell short of the 20% goal, so we repeated the comparison. For attempts 8–14 the medians were 399, 413 and 291 seconds.

Checks finished last in 13 attempts and tied once. The checks job took 348.5 seconds at the median. From the start of `make ci-checks` to the first library tests the median was 256 seconds. The same 25 Cargo invocations dominated that phase on all three paths. Its duration varied from 193 to 301 seconds across runners, enough to offset the parallel work in some attempts.

Applications took 245 seconds at the median, including 58.5 seconds to compile and discover the Hub tests. The slowest suites by median duration were Node (32 seconds), the Authz Cargo gates (19), the OpenAPI feature suite (13) and isolated SSH (13). Each worker prepares its own environment and both compile 255 common crate versions. The split used 35.8% more runner time than separate commands and 41.8% more than the combined command.

All three paths matched on 476 passing default tests, 12 assigned ignored tests, six empty doctest suites, 11 isolated Node cases and the CLI shell scenario. Separate Make invocations repeated 44 default cases in Authz and Platform. A local comparison also verified 56 OpenAPI and 36 process-feature cases.

A [separate five-run comparison](https://github.com/Efferian/Efferian/actions/runs/52176939684) measured the whole change against the original workflow at `91b1cbc`. The split at `4a49dcc` finished before the original workflow in all five pairs. Median time fell 20.3% from 472 (460–616) to 376 (289–385) seconds. Median runner time rose 25.4% from 469 to 588 seconds. The candidate's separate commands took 475 (377–503) seconds. Clearing inherited package metadata in nested Cargo calls reduced `ring` compilations per sequential run from four to two.

The [gate failure](https://github.com/Efferian/Efferian/actions/runs/52172231284/attempts/1) surfaced after 311, 240 and 49 seconds for separate, combined and split runs respectively. The [missing CLI](https://github.com/Efferian/Efferian/actions/runs/52172231297/attempts/1) surfaced after 382, 412 and 204 seconds. Both probes used `f7c598d`. The split returned failure after 277 and 369 seconds, once the other job finished. On retry GitHub retained that job's success. Repeating checks plus the verdict used 376 runner-seconds. Repeating applications plus the verdict used 223. [Skipped and timed-out jobs](https://github.com/Efferian/Efferian/actions/runs/52124351854/attempts/1) also produced failing verdicts.

## Compare or rebalance

Use identical sources and runner classes with fresh targets. Compare separate `make check`, `make test`, `make build` steps, one `make check test build` step, and the two independent jobs with their final result. Include checkout, setup and doctor each time. Collect at least three cold runs of each variant. Record the median and range from creation to completion, initial queue, slowest suites and the sum of job durations. Use matching failing revisions to compare time to the first actionable error. Keep failed attempts separate. Never add nested Cargo durations to the enclosing job.

Revisit the split if two successive windows of ten comparable PRs show a 20% increase in median latency or one group takes over 1.5 times as long as the other. Check queue, setup, compilation and execution separately before moving work. Compare test identities by package, target, features, name and mode, including ignored cases and external checks. Timing is a diagnostic signal.

To roll back, keep the events, permissions and pinned preparation steps. Replace the three CI jobs with one job named `verify` running setup, doctor and `make check test build`. Keep the separate recovery check. Branch protection needs no change.
