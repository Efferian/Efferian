# Efferian

Efferian is a distributed agent tools platform. The Hub, Node and CLI share a Rust workspace with protocol contracts, authorization rules and OS primitives. Each executable installs the ring TLS provider at startup.

## Build from a clean checkout

Use Linux on x86-64 or ARM64 with Git, GNU Make, Bash, GNU coreutils, awk, sed, diff, curl, a local Docker Engine and Docker Compose 5 or newer. Focused reruns also use `flock` from util-linux. The repository pins DevKit 0.6.0 and its Rust toolchain. Run the following commands from the repository root.

```sh
make setup
make doctor
make check
make test
make build
```

The first setup needs network access to fetch the engine, prepare the Rust and OpenSSH test images, and cache locked Cargo dependencies. After setup, checks, tests and builds run with networking disabled. A disconnected runner needs the engine, both images and the Cargo cache staged in advance. The checkout owns one root `Cargo.lock` and a shared `target/` directory.

DevKit builds each application separately so Cargo resolves its production features in isolation. The binaries are named `efferian-hub`, `efferian-node` and `efferian`. To work on one component, use commands such as `make test app=hub` or `make check package=efferian-client`.

Run `make check test build` together to reuse prerequisites. To reproduce one side of PR verification, run `make ci-checks` for checks and library tests or `make ci-applications` for application tests, end-to-end checks and builds. Both must pass for `verify`. See [Verification](docs/verification.md) for focused reruns, test ownership and the separate recovery test over 4 GiB.

## Check a portable tool offline

From the checkout, run the bundled inventory example after `make build`.

```sh
target/debug/efferian check -f docs/examples/portable/deployment.yaml
```

This checks a GET request and a script against their input schemas and examples. It needs no Hub, login or installed target interpreter. Change the argument name `sku` to `item` in a copy of `stock.yaml` to see the failing binding and its JSON pointer.

The [two-Node walkthrough](docs/portable-tools.md) uses the same sources with different working directories. An administrator can preview the exact targets with `plan`, store immutable revisions with `stage`, then run one example on one selected Node with `test`. **A test can change external systems.** Planning and staging never execute the tool.

To share a reviewed set of tools, [publish a profile edition](docs/profile-editions.md). Select exact revisions from a prepared deployment, inspect the changes and grant coverage, then publish the saved plan. A second author cannot silently replace the reviewed selection. The walkthrough uses a local Streamable HTTP service and needs no Node.

## Workspace boundaries

| Component | Responsibility | Direct workspace dependencies |
| --- | --- | --- |
| `efferian-protocol` | Shared wire contracts | None |
| `efferian-platform` | OS primitives | None |
| `efferian-authz` | Authorization policy | Protocol |
| `efferian-client` | Hub API client | Protocol |
| `apps/hub` | Hub executable | Protocol with `openapi` and `schema-regex`, Platform, Authz. Tests may use Client. |
| `apps/node` | Node executable | Protocol, Platform with `process` |
| `apps/cli` | Command-line executable | Protocol with `schema-regex`, Platform, Client |

`make check` runs formatting and Clippy, checks dependency declarations, scans the entire lockfile and inspects the features Cargo actually compiled for each binary. It also checks tracked text for local home paths and private-key headers and enforces the ten-block unsafe budget in Platform. The Rust line-count report is informational. `make test` includes a fresh-process TLS check and an offline MCP transport test, plus end-to-end checks with the real Hub, Node and CLI. Protocol tests also run with the optional `openapi` and `schema-regex` features to check generated schemas and deterministic regex verification.

## Platform primitives

Use separate sidecar files such as `hub.lock` and `node.lock` for exclusive instance locks. `PrivateFs` manages private directories, bounded secret reads, private regular-file validation (`0400`/`0600`, single link, current owner) and atomic file replacement. If an atomic write reports `sync_published_parent`, the complete replacement is visible and its crash durability is unknown. Verify the visible state before retrying. Path validation assumes that operators keep the relevant directory entries, sensitive files and ACLs under trusted control throughout use. Configure every operator-created mount alias that exposes protected state under an allowed root as a forbidden root. Working directories and the parents of SSH files require directory search permission. Startup cleanup runs under the instance lock before any ephemeral guards are issued. Each guard owns its entry name through removal. On Linux, restoring owner permissions on an unreadable directory uses the service's mounted procfs at `/proc/self/fd`.

Only Node enables the Platform `process` feature. Its `ProcessHandle` owns the group through cleanup and keeps the leader unreaped until the final group signal. Explicit termination gives signalable group members the full TERM grace period, then escalates and collects the leader. Callers retain the handle through cleanup. Take each piped stdout and stderr and read both concurrently with waiting, or select inherited or null output when a stream is unused. Spawn on a thread with SIGCHLD unblocked and keep signal delivery and child collection available to the handle. Pipe registration errors after OS spawn trigger group cleanup and leader collection. The command may already have performed work when such an error is returned. The guarantee covers the original process group while Node is running.

## Start a local installation

After `make build`, start a private Hub from the checkout. Use a short configuration path and a free loopback port. This example uses a temporary directory. Save its name to manage the same installation in another shell.

```sh
export PATH="$PWD/target/debug:$PATH"
umask 077
demo=$(mktemp -d /tmp/efferian.XXXXXXXX)
export EFFERIAN_CONFIG_DIR="$demo/config"
printf '%s\n' "$EFFERIAN_CONFIG_DIR"
efferian local up --init --port 8080
efferian local status
efferian --local status -o json
efferian local down
efferian local up
```

`--init` creates the installation and its first administrator credential once. The services continue after the CLI exits. `local status` checks the processes. `--local status` uses that administrator's API access over a private Unix socket. Your saved contexts stay untouched. A later `local up` keeps the same port, data and identities.

To add a Node and prepare the [counting example](docs/examples/local/count.yaml), continue in the same shell. The example uses `/usr/bin/python3`. **Run only trusted code.** The Node runs as your OS user and can read your files. The working directory restriction provides no sandbox.

```sh
mkdir "$demo/work"
cp -R docs/examples/local "$demo/source"
sed -i "s|/srv/efferian-work|$demo/work|" "$demo/source/deployment.yaml"
efferian local up --work-root "$demo/work" -f "$demo/source/deployment.yaml" \
  --out "$demo/prepared.json"
```

Preparation stores a revision without executing it. To run the example once and see a count of `2`, explicitly select the Node. Then stop both services.

```sh
node=$(efferian local status -o json | python3 -c 'import json, sys; print(json.load(sys.stdin)["node_id"])')
efferian --local test -f "$demo/prepared.json" --tool count --node "$node" -o json
efferian local down
```

If work or receipts are pending, let them finish and retry `local down`. It keeps the installation on disk. See [local commands](docs/client-cli.md#manage-local-services) for target selection and [shutdown and recovery](docs/hub-operations.md#manage-a-local-installation) for interrupted operations.

## Run a standalone Hub

For manual service management and custom configuration, use a separate directory. In one terminal run these commands from the checkout.

```sh
export PATH="$PWD/target/debug:$PATH"
umask 077
mkdir -p "$HOME/.local/share"
mkdir "$HOME/.local/share/efferian-demo"
cd "$HOME/.local/share/efferian-demo"
efferian-hub init --state-dir ./hub-state --admin-token-out ./hub-admin.token
efferian-hub serve --state-dir ./hub-state
```

Open another terminal in the checkout to sign in and inspect the installation.

```sh
export PATH="$PWD/target/debug:$PATH"
cd "$HOME/.local/share/efferian-demo"
export EFFERIAN_CONFIG_DIR="$PWD/cli"
efferian auth login --context local --hub http://127.0.0.1:8080 --token-file ./hub-admin.token
efferian status -o json
efferian events --follow=false
```

Keep the state directory, token and CLI credentials private and out of version control. The Hub supports principals, API tokens, Node enrollment, the WebSocket bridge, events and local recovery. Unrestricted human administrators on a live Hub can configure shared accounts, register and discover upstreams, stage tools, test managed revisions, read individual results and publish or disable profiles. Profile invocation, external tool calls, grant management and serving MCP remain unavailable. The [OpenAPI document](contracts/openapi-hub.json) describes all 37 operations on 31 paths. The [CLI and SDK guide](docs/client-cli.md) covers contexts, API access and resuming event streams.

Use the same build for every component. Start with empty Hub and Node state, fresh registrations and a new CLI configuration. The REST prefix is `/v1`. The API contract, bridge, databases and CLI config use version 2. Intermediate builds can share that number despite incompatible formats. There is no migration or mixed-build operation. Before changing state, clients verify the contract and the expected `hub_id` and `history_id` against `GET /v1/info`. Restarting the same build preserves both IDs.

## Connect a standalone Node

Issue a one-time ticket using `efferian node enroll`. Run the printed command on the execution host, supplying the ticket on stdin and verifying both IDs. Start `efferian-node serve` with that state directory and check for `ready` using `efferian node get`. The Node persists identity and receipt metadata. Credentials live in a separate private file and execution output stays in bounded memory. See [Node enrollment and settings](docs/hub-operations.md#enroll-and-run-a-node).

The offline integration tests exercise the real Hub and Node with a loopback TLS proxy. They also run the local lifecycle, test the portable examples on two Nodes and exercise process pipes, receipt delivery and OpenSSH with a test bridge peer. The test image supplies Python and OpenSSH. Run `make test app=node` for the Node's Rust checks alone.

## Hub storage and recovery

The Hub owns a single SQLite writer under `hub.lock`. WAL, full synchronous commits by default and read-only snapshots separate writes from readers. State changes and their events commit together. The default logical budget is 4 GiB. Allow additional filesystem space for WAL, staging and backups.

Use `efferian-hub sqlite-snapshot` for an online backup and protect the master key separately. A snapshot cannot serve directly. Restoring to a new directory preserves the Hub ID, starts a **new history** and revokes existing credentials. Recovery is limited to loopback administration with work and enrollment closed. Populated catalog or execution snapshots and returning to live operation are unsupported. Follow [Hub operations](docs/hub-operations.md#back-up-and-restore) before restoring.

Run `make gate_sqlite_hygiene` to verify both schemas and SQLite settings. `make test app=hub` also exercises process crashes, rollback, bounded maintenance and recovery.

## License

Efferian is licensed under the GNU Affero General Public License v3.0 only. DevKit files and retained template configuration carry the DevKit MIT notice. [Efferian license](LICENSE) · [DevKit notice](.devkit/runtime/LICENSE)
