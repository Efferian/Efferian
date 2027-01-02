# Efferian CLI and Rust SDK

## Manage local services

The [local walkthrough](../README.md#start-a-local-installation) starts a loopback Hub, adds one Node, prepares a script and runs it separately. Install the three binaries from one build side by side. Keep them unchanged for the life of the installation. Use a short, private configuration directory. For example, from a shell with the binaries on `PATH` and port 8090 available, run the following commands.

```sh
umask 077
demo=$(mktemp -d /tmp/efferian.XXXXXXXX)
mkdir "$demo/work"
efferian --config-dir "$demo/config" local up --init --port 8090
efferian --config-dir "$demo/config" local up --node --work-root "$demo/work"
efferian --config-dir "$demo/config" local status -o json
efferian --config-dir "$demo/config" --local node list
efferian --config-dir "$demo/config" local down
```

Each configuration directory selects one installation under `local/`. The [directory selection rules](#connect-to-a-hub) apply even if there is no saved context. Local management never selects or changes a named context. Use `--local` explicitly on network commands to use the local owner token. It conflicts with `--context`, `auth`, `context`, `check` and `local` commands. A context named `local` is an ordinary saved context.

- Use `local up --init` once. The Hub binds to `127.0.0.1` on port 8080 by default. Choose a different port with `--port` at initialization. Repeating `--init` fails. Use `local up` to start missing services or to verify a running installation.
- Add a Node with `--node` or `-f`, including at initialization. The first addition requires `--work-root` with an existing absolute directory outside the configuration tree. Neither directory may contain the other. The Node keeps this root across restarts. It runs **trusted code as your user**, with access to your files and credentials. It gets no extra SSH roots or outbound network allowances.
- Use `local up -f deployment.yaml --out prepared.json` to check, plan and stage. Before the first enrollment, use `selector: {kind: tag, tag: local}` in every operation and omit `node_ids`. After enrollment you can pin just the local ID or use it as the sole fixed target. An unpinned tag that also selects another Node fails, even when that Node is offline.
- Choose an unused output path. Keep single-link regular source files (no symlinks) and outputs outside the configuration directory (`--config-dir`). Preparation checks every target again before writing revisions. It neither runs the example nor publishes a profile, creates accounts or grants access. A partial failure can leave earlier revisions in the catalog. Inspect `stage.entries` when present. A new `up -f` makes a new plan. Unchanged inputs and pins reuse revisions.
- Run `efferian --local test -f prepared.json --tool NAME --node ID` only when ready for a real execution. Use the `node_id` from `local status -o json`. Keep the original deployment and sources in place. A second test requests another execution.

With `-o json`, each management command prints one report, including on operational failure. Check the exit code even if the services are `ready`. Preparation can fail independently. Status succeeds for `absent`, `ready` and `stopped`. For `starting`, `degraded`, `stopping`, `interrupted` or `conflict`, inspect `phase`, `admission`, `reason`, `last_failure` and `next`. Operational failures exit 1 and usage errors exit 2. See [shutdown and recovery](hub-operations.md#manage-a-local-installation) before acting on an interruption.

## Connect to a Hub

Start a [standalone Hub](../README.md#run-a-standalone-hub). In a second terminal use the same private working directory and put the built binaries on `PATH`. The examples below use `jq` for JSON extraction.

```sh
umask 077
export EFFERIAN_CONFIG_DIR="$PWD/cli"
efferian auth login --context local --hub http://127.0.0.1:8080 \
  --token-file ./hub-admin.token
efferian status -o json
efferian context list
```

Login checks the anonymous `GET /v1/info` response for contract 2 before sending your API bearer token. It verifies the credential against `/v1/me` with both IDs, pins `hub_id` and `history_id` and makes the context active. A concurrent change to the trusted endpoint or identity aborts the login. A normal restart keeps both IDs.

The CLI chooses its directory from `--config-dir`, `EFFERIAN_CONFIG_DIR`, an absolute `$XDG_CONFIG_HOME/efferian` or `$HOME/.config/efferian` in that order. It writes `config.toml` version 2 and separate token files with mode `0600` inside a `0700` directory. The input file must have one link, belong to the current user and have mode `0400` or `0600`. Login leaves it in place. Use `--token-stdin` to read a credential from stdin. Saved contexts also work on read-only mounts. Older or incomplete configurations are rejected. Use a fresh directory for a new installation.

Select a default with `context use NAME`, override it once with `--context NAME` or remove a context and its managed credential with `context rm NAME`. A saved name cannot switch to a different Hub. Use another context for that Hub. `context set-profile SLUG` saves a local preference only.

For HTTPS with a private CA, pass `--ca-cert PATH` to login. The context saves a copy of the PEM bundle alongside the public WebPKI trust roots. Supply a new bundle to rotate it or use `--clear-ca-cert` to return to public roots alone. The CLI, SDK and Node accept reverse proxy prefixes such as `/efferian` with one slash between segments. Use `--allow-insecure-http` only for deliberate plaintext beyond loopback or a change from HTTPS to HTTP.

## Manage identities and Nodes

Use `-o json` for scripts. With administrator access, create a member, issue a short-lived token and inspect its metadata.

```sh
efferian principal put build-user --kind member
member=$(efferian principal get build-user -o json | jq -er .principal_id)
efferian token create "$member" --label smoke --ttl 15m > ./member.token
efferian token list --principal "$member" -o json
```

`token create` writes one credential and a newline to stdout. The token ID goes to stderr. Keep the output private. If writing the credential fails, use the reported ID to revoke the token with `efferian token revoke TOKEN_ID` using the same `--config-dir` and `--context` — or `efferian --local token revoke TOKEN_ID` with the same `--config-dir` for a managed local installation (or an unrestricted authorized operator token for the same installation if the current token is narrowed and receives `403 token_narrowed`). For a full JSON request use `principal put NAME -f FILE` or `token create -f FILE`. Use `-` for stdin. An omitted `limits` field adds no target filter. An empty array excludes all targets. Nonempty lists are currently rejected.

To suspend the member above, run `efferian principal disable "$member"`. Use `principal enable ID` to allow access again. Only disabled managed agents can be removed with `principal rm ID`. The Hub returns `409 resource_in_use` if the principal is ineligible or existing references prevent removal.

List commands for principals, tokens and Nodes support `--limit`, `--cursor` and `--all`. Pass the returned `next_cursor` unchanged with the same principal, route and filters. A null cursor marks the end. On `410 resync_required` restart the list without a cursor.

```sh
efferian node enroll lab-node --tag lab --ttl 15m > ./node.ticket
efferian node list -o json
```

A ticket alone does not register a Node. The command on stderr includes `--hub-id`, `--history-id` and `--token-stdin`. Verify both IDs and supply the ticket on the target host. `node reenroll NAME_OR_ID` produces a replacement ticket for `efferian-node enroll --replace`. Use `node get ID` to check readiness, `node revoke ID` to revoke a credential and `node rm ID` to remove a revoked Node. See [Node enrollment](hub-operations.md#enroll-and-run-a-node) for the full exchange and rotation procedure.

## Prepare a tool and run an example

Start with `efferian check -f deployment.yaml`. This offline command checks operations and bindings before CLI context lookup. It checks managed input schemas and examples locally. Resolving upstream contracts requires the Hub. For a live installation use the [portable tool walkthrough](portable-tools.md) to set up a shared account and prepare a revision. The remaining steps use an unrestricted human administrator token.

| Command | Effect |
| --- | --- |
| `account get SLUG --shared` | Read the ID, kind, secret version and availability. |
| `account put SLUG --shared --secret-from file:PATH` | Create from a JSON secret. Include `--upstream-id ID` for an upstream credential. Supply both `--account-id ID` and `--secret-version N` to rotate. |
| `plan -f deployment.yaml --out plan.json` | Resolve targets, validate and predict changes without writing Hub state. |
| `stage -f deployment.yaml --plan plan.json --out prepared.json` | Recheck every entry, then conditionally store each revision in order. |
| `test -f prepared.json --tool SLUG --node NODE_ID` | Run that revision's example once. This can have external effects. |
| `execution get ID` | Read metadata. Add `--sensitive` to request captured output. |
| `upstream add SLUG -f registration.yaml` | Register a destination. To change only its context approval, supply both `--upstream-id ID` and `--config-version N`. |
| `upstream discover SLUG [--account ACCOUNT]` | Contact the service and replace the cached methods on success. |
| `upstream get SLUG` | Read destination metadata and the last catalog without network access to the service. |
| `profile plan -f prepared.json --profile profile.yaml --out release.json` | Review the complete next edition, differences and grant coverage. Save the report separately for later inspection. |
| `publish -f prepared.json --plan release.json` | Publish exactly the reviewed edition. A lost response can be retried with those files. |
| `profile get SLUG [--edition-id ID]` | Read the active state or an exact retained edition. |
| `profile disable SLUG --profile-id ID --edition-id ID --access-revision N` | Disable the reviewed active edition. |

Use `-o json` for machine-readable output. Keep the sources beside their deployment as the CLI rereads them during stage, test, profile planning and publication. See [Profile editions](profile-editions.md) for a complete example and retry rules. Protect the plan, prepared and release files, which contain local paths and identifiers. Choose new output names. With `--local`, `plan`, `stage`, `test`, `profile plan`, `publish`, `upstream add` and `account put --secret-from file:...` enforce the same path boundaries as `local up -f`: source, registration, profile, plan, prepared and release files must be single-link regular files without symlinks, and all inputs and `--out` must stay outside `--config-dir`. A failed stage may have saved earlier entries. Retry the original plan with unchanged inputs and a fresh output name.

A test waits once for up to 15 seconds. It prints the execution ID if known and exits nonzero for pending, failed or unknown work and missing required results. Reading an execution exits successfully when the read succeeds. Always inspect its state and output availability. Do not retry a test automatically. A new CLI test requests another execution.

## Resume events

Fetch one JSON page and resume at the last scanned position.

```sh
efferian events --follow=false --limit 50 > ./page.json
cursor=$(jq -er .next_cursor ./page.json)
efferian events --after "$cursor" --follow=false
```

- A page scans up to `--limit` rows (1 to 500, default 50). Even an empty page can advance. Process the items, save `next_cursor` and continue while `has_more` is true. `head_cursor` is the position at the end of that read snapshot. Use it only to skip the remaining backlog intentionally.
- `efferian events --after "$cursor"` follows the NDJSON stream. It prints event frames with a nested `event` and `next_cursor`. It skips pings. After a transport error the CLI can reconnect once from the last successfully flushed position. Process each frame before recording its cursor in your own consumer.
- Both feeds accept the same comma-separated `--kinds` filter. A `cur2_` position belongs to a Hub, history, principal and filter. Use it unchanged. It conveys no authority. A bare sequence number or malformed cursor yields `400 invalid_input`.
- The valid interval is inclusive from the greater of `history_floor_seq` and `events_pruned_through_seq` to `events_head_seq`. For a different scope or a position outside this interval, the Hub returns `410 resync_required` with `oldest_available_seq` and `latest_seq`. A running stream can send a final `resync_required` frame. Rebuild local state from the current resources and select a fresh position explicitly. An old cursor remains invalid even when the new history reaches the same sequence.

## Accept a restored history

After [restoring a snapshot](hub-operations.md#back-up-and-restore), keep the installation isolated on loopback. A login under the existing context name reports the change without replacing the saved binding. Check the original Hub ID and confirm the new history against the local installation. Use the newly issued recovery token and explicitly accept the verified change.

```sh
efferian auth login --context local --hub http://127.0.0.1:8080 \
  --token-file ./recovery-admin.token --accept-history-change
efferian status -o json
```

Expect `mode` to be `recovery`. Accepting the change updates this context only. Work, enrollment and the bridge stay closed. A different Hub ID is always rejected for that context.

## Use the Rust SDK

`efferian-client` provides typed access to all 37 operations in the [OpenAPI document](../contracts/openapi-hub.json). Use the public `info()` call to inspect an endpoint. Verify the pair through a trusted channel, then use those IDs for the lifetime of a client. The following functions run inside a Tokio runtime.

```rust
use efferian_client::{
    ApiToken, ClientError, EnrollmentExchanged, EnrollmentToken, HubClient,
    protocol::{ExchangeEnrollment, HistoryId, HubId},
};

pub async fn connect(
    url: &str,
    hub: HubId,
    history: HistoryId,
    token: ApiToken,
) -> Result<HubClient, ClientError> {
    let client = HubClient::builder(url).hub_id(hub).history_id(history).build()?;
    client.verify_identity().await?;
    let client = client.with_api_token(token);
    client.me().await?;
    Ok(client)
}

pub async fn register(
    client: &HubClient,
    ticket: &EnrollmentToken,
) -> Result<EnrollmentExchanged, ClientError> {
    client.exchange_enrollment(ticket, &ExchangeEnrollment::New).await
}
```

Clones share a connection pool, TLS settings and immutable pins. The SDK shares a successful anonymous pin check across `verify_identity()`, mutations and pinned catalog and execution reads. It checks again before each exchange and `bridge_connect(&node_token)`. Supply `ExchangeEnrollment::Rotate { expected_node_id }` for rotation. Exchange uses the ticket as bearer. Handle the returned Node credential privately. Never retry a ticket exchange automatically after losing the response.

On Unix, call `HubClient::builder(url).unix_socket(path)` along with the Hub and history pins to send the same API requests over a trusted absolute socket path. Use the installation's literal loopback HTTP address and port, without a prefix or CA bundle. The URL supplies the Host header. This transport never falls back to TCP, follows redirects or uses an HTTP proxy. The caller must verify ownership of the socket and its directory. Service management stays private to the CLI and the local installation.

Use `get_shared_account`, `put_shared_account`, `plan_tool`, `put_tool`, `test_tool` and `get_execution` with that pinned client. Build the PUT from the candidate you reviewed and the plan's `expected`, `proposed_version` and `pins`. Use the returned tool ID, version, digest and target when forming a test. Keep its request ID and original arguments if the outcome is uncertain. [Retry rules](portable-tools.md#api-and-retries) apply even after a timeout.

```rust
use efferian_client::{ClientError, ExecutionDetail, ExecutionQuery, HubClient};
use efferian_client::protocol::ExecutionId;

pub async fn read_test(
    hub: &HubClient,
    id: ExecutionId,
) -> Result<ExecutionDetail, ClientError> {
    let query = ExecutionQuery { wait_ms: 5000, sensitive: false };
    hub.get_execution(id, &query).await
}
```

Register a destination with `put_upstream`, inspect it with `get_upstream` and refresh its catalog explicitly with `discover_upstream`. Keep review and publication separate. Store the returned `plan.publication` alongside the report and pass that exact object to the write after approval.

```rust
use efferian_client::{
    ClientError, HubClient, ProfilePlan, ProfilePlanRequest, Publication, PublishResponse,
};

pub async fn review(
    hub: &HubClient,
    slug: &str,
    selection: &ProfilePlanRequest,
) -> Result<ProfilePlan, ClientError> {
    hub.plan_profile(slug, selection).await
}

pub async fn publish_reviewed(
    hub: &HubClient,
    reviewed: &Publication,
) -> Result<PublishResponse, ClientError> {
    hub.publish_profile(reviewed).await
}
```

Use `get_profile(slug, None)` for the current state or `get_profile(slug, Some(edition_id))` for one retained edition. To disable, pass the reviewed active profile ID, edition ID and access revision in a `DisableProfileRequest` to `disable_profile`. The client checks the response against the requested installation and conditions. It never refreshes a plan or retries a write on your behalf.

Use `events(Some(&cursor), None, &[])` for a page and `stream_events(Some(&cursor), &[])` followed by `next_frame()` for a stream. Event requests omit the history header to allow a precise `410` response. `ClientError::status()` and `problem()` expose server errors. Missing pins, local identity mismatches and incompatible info responses have distinct errors. A `409`, `410` or `426` never changes the pins. After verification of a new history, construct a new client and discard old cursors.
