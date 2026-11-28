# Running an Efferian Hub

## Initialize and serve

Build the Hub with `make build app=hub`. Put the resulting `efferian-hub` executable on your `PATH` for the commands below. A new installation needs a state directory and an initial human administrator.

```sh
efferian-hub init --state-dir ./hub-state --admin-token-out ./hub-admin.token
efferian-hub serve --state-dir ./hub-state
```

The default administrator name is `admin`. Serve listens on `127.0.0.1:8080` by default. Serve and offline administration take an exclusive `hub.lock` and require an existing database and matching master key. The state directory is private (`0700`). Init creates the key and token file with mode `0600`. The Hub also accepts an existing owner-only key with mode `0400`. Keep the token and master key in protected storage.

Omit `--admin-token-out` or pass `-` to receive the initial token on stdout exactly once. Output files use a new path in an existing writable, operator-controlled directory. The Hub reserves a private temporary file there before issuing a token. It rejects output paths inside its initialization staging directory. If initialization reports that the database was published but token delivery failed, stop any running Hub and use offline token recovery. A failed initialization can leave the master key on disk. Inspect the database and key together before retrying.

`GET /v1/health` returns a minimal liveness response. `GET /v1/info` reports the Hub ID and version. `GET /v1/openapi.json` describes the routes and credentials. The current identity and token scope are available at `GET /v1/me` with an API bearer in the `Authorization` header. An unrestricted human Admin with a global admin grant can use `GET /v1/admin/status`.

## Configure access

Serve accepts an optional `--config PATH` to read a flat TOML file. Offline token recovery accepts the same file, including the SQLite page budget. Command flags take precedence over environment variables, then TOML, then defaults. Each TOML key has an environment variable consisting of `EFFERIAN_HUB_` followed by the uppercase key. Host, origin, and egress CIDR lists (`allowed_hosts`, `allowed_origins`, `allowed_egress_cidrs`) use TOML arrays or comma-separated values with no empty elements or whitespace around each element in the environment and flags.

| Setting | Default | Flag where available |
| --- | --- | --- |
| `state_dir` | Required | `--state-dir` |
| `listen` | `127.0.0.1:8080` | `--listen` |
| `allowed_hosts` | Loopback authorities for the bound port | `--allowed-hosts` |
| `allowed_origins` | `[]` | `--allowed-origins` |
| `max_active_tokens_per_principal` | `64` | `--max-active-tokens-per-principal` |
| `sqlite_synchronous` | `full` | |
| `max_page_count` | `1048576` | |
| `allowed_egress_cidrs` | `[]` | |
| `allow_insecure_http_egress` | `false` | |
| `max_tcp_connections` | `2048` | |
| `max_pre_auth_in_flight` | `128` | |
| `max_app_requests` | `1024` | |
| `max_requests_per_principal` | `64` | |
| `max_control_requests` | `64` | |
| `max_runtime_ms` | `300000` | |
| `upstream_hard_timeout_ms` | `300000` | |
| `deadline_grace_ms` | `30000` (min `30000`) | |
| `max_node_concurrent_executions` | `64` (range `1..=1024`) | |
| `max_concurrent_waiters` | `512` | |
| `max_concurrent_waiters_per_principal` | `32` | |
| `max_event_streams` | `256` | |
| `max_event_streams_per_principal` | `8` | |
| `max_concurrent_upstream_executions` | `256` | |
| `max_concurrent_upstream_executions_per_upstream` | `32` | |
| `max_concurrent_upstream_executions_per_principal` | `16` | |
| `max_managed_agents_per_member` | `16` | |
| `max_managed_agents_per_orchestrator` | `256` | |
| `max_active_nodes_per_orchestrator` | `256` | |
| `max_pending_enrollments_per_issuer` | `64` | |
| `orchestrator_agent_token_ttl_ms` | `86400000` (max `86400000`) | |
| `orchestrator_enrollment_ttl_ms` | `900000` (max `900000`) | |

The Hub serves HTTP/1. Terminate external TLS at a trusted reverse proxy and forward an allowed Host authority. Any non-loopback listener requires an explicit, nonempty `allowed_hosts` list. Match the authority exactly, including a port when clients send one (canonical ports `1..=65535` without leading zeros). Loopback defaults are `127.0.0.1:<port>`, `localhost:<port>` and `[::1]:<port>`. The health probe accepts any syntactically valid Host. Origin checks apply whenever a client supplies an Origin header. Use HTTP or HTTPS origins with no path; default scheme ports (`:443` for `https`, `:80` for `http`) are normalized. A client can pin the Hub identity by sending the expected Hub ID in `X-Efferian-Hub`.

Administrators can manage principals, grants and API tokens at `/v1/principals`, `/v1/grants` and `/v1/tokens`. Grants are allow-only. Tokens can narrow their principal's access (up to 256 entries each in `allowed_profiles` and `allowed_nodes`; up to 64 entries in `allowed_node_tags` and enrollment `tags`). Token labels are trimmed and must be 1 to 128 bytes without ASCII control characters. In `GET /v1/me`, `owned_agents` follows `GET /v1/principals` visibility (populated for unrestricted global Administrators and Members). Member and orchestrator delegation stays within managed resources and token scope. Promoting a service to orchestrator returns `409 quota_exceeded` when its existing managed agents exceed the configured limit. Disabled agents count until they are deleted or claimed by garbage collection. A mutation that would remove the last active human Admin with a global admin grant returns `409 last_admin`.

## Enroll and run a Node

Build the Node with `make build app=node` and put `efferian-node` on the execution host. The Hub URL may include a reverse-proxy prefix with a single slash between segments. Forward HTTP/1.1 upgrades to `/v1/bridge/connect` and allow the `Authorization` and `X-Efferian-Hub` headers. For private PKI, pass the PEM CA bundle to both Node commands with `--ca-cert`. Plain HTTP is allowed by default for loopback IP literals, including IPv4-mapped IPv6 loopback, and for `localhost` when all its addresses are loopback. `--allow-insecure-http` explicitly enables HTTP at other addresses.

On an administrator host, create a private curl header file and mint a one-time ticket. This example uses `jq` to extract the ticket and Hub ID.

```sh
umask 077
hub=https://tools.example.org/efferian
hub_id=$(curl --fail --silent --show-error "$hub/v1/info" | jq -er .hub_id)
printf 'Authorization: Bearer %s\n' "$(cat ./hub-admin.token)" > ./hub-admin.header
curl --fail --silent --show-error --header @./hub-admin.header \
  --json '{"target_node_name":"runner","tags":["linux"]}' \
  "$hub/v1/enrollment/tokens" | jq -er .enrollment_token > ./enrollment.token
```

Transfer the ticket securely to the Node host. The command prints the Node and Hub IDs. Keep `node.token` and `node.sqlite3` under the private state directory.

```sh
efferian-node enroll --state-dir ./node-state --hub "$hub" --hub-id "$hub_id" \
  --token-stdin < ./enrollment.token
efferian-node serve --state-dir ./node-state \
  --allowed-cwd-root /srv/work \
  --allowed-ssh-root /srv/ssh
```

`--token-file` also accepts an owner-only regular file with mode `0400` or `0600`. Once the ticket has been exchanged, remove the ticket file. A Node holds `node.lock` through shutdown, including process cleanup and SQLite checkpointing. Use a dedicated ephemeral directory per Node. Serve takes an exclusive lock on that directory before wiping its script and SSH subdirectories. Use `GET /v1/nodes/{id}` to check `live_status`. `syncing` means it is reconciling local work and receipts. `ready` admits new invocations. The effective execution limit is the smaller of the Hub and Node limits.

Serve accepts a flat TOML file via `--config`. Flags take precedence over `EFFERIAN_NODE_*` variables, then TOML, then defaults. Use the uppercase key after the environment prefix. Path lists in environment variables use the OS path separator. Repeat root flags to replace the configured list. CWD and SSH roots must already exist and are canonicalized at startup.

| Setting | Default | Flag where available |
| --- | --- | --- |
| `state_dir` | Required | `--state-dir` |
| `ephemeral_dir` | `<state_dir>/ephemeral` | `--ephemeral-dir` |
| `ca_cert` | System-independent WebPKI roots | `--ca-cert` |
| `allow_insecure_http` | `false` | `--allow-insecure-http` |
| `allowed_cwd_roots` | `[]` | `--allowed-cwd-root` |
| `allowed_ssh_roots` | `[]` | `--allowed-ssh-root` |
| `forbidden_roots` | `[]` | `--forbidden-root` |
| `max_concurrent_executions` | `4` (range `1..=1024`) | |
| `max_runtime_ms` | `300000` | |
| `max_page_count` | `65536` | |
| `allow_identity_file` | `false` | |
| `allowed_egress_cidrs` | `[]` | |
| `allow_insecure_http_egress` | `false` | |

Command and Script need an allowed working directory. SSH needs a trusted `known_hosts` file under an allowed SSH root and a passphrase-free key supplied by an account or by an explicitly enabled identity file. HTTP egress checks literal and resolved IPs, uses its own TLS policy and rejects redirects. Run Node under a dedicated OS user or in a container for isolation. Working-directory checks and process groups provide path validation and process cleanup. Include any mount aliases for the state and ephemeral directories in `forbidden_roots`.

After a link interruption the Node keeps running local actions and replays their receipts when it reconnects. An unacknowledged completion can be replayed for up to 24 hours from its local reservation or pre-start rejection. On normal shutdown the Node terminates its process groups and gives the open WebSocket a bounded window to deliver pending in-memory receipts, including `unknown` for interrupted actions. The Hub's acknowledgement frees a slot in this window immediately. The Node persists acknowledged receipt metadata after closing the socket. If the daemon crashes, a locally unacknowledged `running` receipt recovers as `unknown`. The Hub keeps any result it already committed. Under RAM pressure the Node can discard old receipt output and report `output_discarded_reason` as `ram_cap`.

To rotate a credential, stop Node and mint a new ticket with `POST /v1/nodes/{id}/reenroll-tokens` as an unrestricted global Admin. Run `enroll --replace` with the new ticket. It preserves the Node ID and its SQLite receipts. If the same Hub moved, supply its new `--hub` URL and add `--allow-hub-url-change` with the original `--hub-id`. Recovery also works with an existing SQLite database and a missing token file. In a credential incident, `POST /v1/nodes/{id}/revoke` removes access and settles active Hub executions as `unknown`. The Node stops when the Hub authenticates the revocation.

## Publish and invoke tools

The Hub executes external Streamable HTTP MCP tools. Managed tools execute on an enrolled Node. An authorized new invocation targeting an offline or syncing Node returns retryable `503 node_offline`. A replay with the same `request_id` can still retrieve the original execution.

An unrestricted Admin registers upstreams at `/v1/upstreams`, defines tools at `/v1/tools`, and sets profile bindings at `/v1/profiles`. An effective tool update creates an immutable revision. For upstream tools, the tool detail includes the effective annotations of that revision. The Hub takes the input schema from the discovery cache on each tool update. A profile binds public names to specific revisions and serves them after `POST /v1/profiles/{slug}/publish` creates an edition. Use `GET /v1/profiles/{slug}/tools` to list tools and `GET /v1/profiles/{slug}/tools/{public_name}` for the input schema and available targets. Profile, edition, tool and upstream disable routes take effect for new invocations. Resource deletion returns `409 resource_in_use` while active references exist.

Members can store private accounts through `/v1/accounts` and bind them through `/v1/account-bindings/me/{upstream_slug}` where they can access a published caller-bound tool. An Admin can manage shared accounts and refresh an upstream's discovery cache explicitly. Replacing a binding requires permission to remove its current account and assign its replacement. If a member loses visibility of an upstream with a bound private account, an Admin can remove the binding using `DELETE /v1/account-bindings/{principal_id}/{upstream_slug}`. The member can then delete the account once all other references have cleared. Account reads return metadata. Changing an upstream URL to a different origin requires removing its HTTP authentication accounts or creating a separate upstream.

Use `POST /v1/profiles/{slug}/invoke` with a UUIDv7 `request_id` if the request may need to be repeated. Keep the same invocation inputs on retry. An authorized replay returns the original execution even after a catalog update or target disconnect. A change to the invocation inputs returns `409 request_id_conflict`. A pending invocation returns `202` and an execution ID. Use `GET /v1/executions/{id}` to read its state and add `wait_ms` up to `25000` to wait for a terminal state. Use `sensitive=true` to request the result where permitted. Cancel with `POST /v1/executions/{id}/cancel`.

For a published profile named `demo` with a tool named `echo`, invoke it after the target is ready and read the result with the returned execution ID.

```sh
execution_id=$(curl --fail --silent --show-error --header @./hub-admin.header \
  --json '{"public_name":"echo","arguments":{"text":"hello"},"wait_ms":0}' \
  "$hub/v1/profiles/demo/invoke" | jq -er .execution_id)
curl --fail --silent --show-error --header @./hub-admin.header \
  "$hub/v1/executions/$execution_id?wait_ms=5000&sensitive=true"
```

## MCP gateway

Point a Streamable HTTP MCP client at `/mcp/{profile_slug}` or `/mcp/{profile_slug}/v/{version}` and send `Authorization: Bearer <token>` on every request. Send JSON with `Content-Type: application/json` and accept both `application/json` and `text/event-stream`. The Hub applies its Host and Origin policy before dispatch. The gateway is stateless and supports authenticated `POST`. Authenticated `GET` and `DELETE` return `405` with `Allow: POST`.

The first page of `tools/list` includes `efferian_search`, `efferian_inspect`, `efferian_invoke`, `efferian_execution_get` and `efferian_execution_cancel`. Full editions also list every visible direct tool. Curated editions add featured tools. Search editions expose the control tools and use `efferian_search` for discovery. Restart listing without a cursor if the current edition changes between pages.

Search matches the full tool description and returns a UTF-8 preview of up to 512 bytes per match. Use `efferian_inspect` to read the full description and schema.

For a direct `tools/call`, SDK clients can set `efferian/target`, `efferian/request_id` and `efferian/wait_ms` in `params._meta`. To retry, reuse the same UUIDv7 request ID and invocation inputs. The `efferian_invoke` control tool accepts these options as `target`, `request_id` and `wait_ms` in its arguments.

An automatic call waits up to 15 seconds by default. An asynchronous binding returns immediately by default. A running reply contains an `execution_id`. Call `efferian_execution_get` with that ID to wait for completion. It returns a completed result immediately and waits up to 20 seconds by default for an active execution. It includes the output when authorized. Use `sensitive: false` for metadata only. Both wait budgets accept up to 25 seconds. Requests with a progress token may switch to SSE to send progress every five seconds on the same `POST`. Configure proxies to pass that stream through without buffering. A dropped client connection ends the wait and the accepted execution can still finish. Use `efferian_execution_cancel` to request cancellation. Execution reads and cancels are scoped to the profile and to the edition on pinned routes.

Fast upstream calls return the original MCP result. When retrieving an upstream execution, the first content block contains execution metadata and subsequent blocks preserve native text, image, audio, resource and resource-link content. Managed results show a combined preview of up to 64 KiB of stdout and stderr. The API bearer and its grants control result access, including on later polls.

An Admin refreshes an external MCP catalog explicitly with `POST /v1/upstreams/{slug}/discover`. Configure HTTPS upstream URLs and narrowly scoped account credentials. Caller-bound invocations require the caller's authorized binding. The Hub reuses upstream sessions by upstream configuration and credential version, caps JSON responses and individual SSE events at 2 MiB, and disables redirects and transparent HTTP retries. If an upstream session expires during a call, the execution can become `unknown` with `effect_may_have_occurred: true`. The next new invocation can open a new session. An idempotent replay returns the recorded execution.

If the tool's runtime budget or the Hub's upstream timeout expires while the Hub is still opening the connection, the execution reports `upstream_unavailable` with `effect_may_have_occurred: false`. If the timer expires after the Hub hands off the tool POST, it reports `upstream_timeout` with `effect_may_have_occurred: true`.

## Resume events and stop the Hub

`GET /v1/events` returns a JSON page. `GET /v1/events/stream` returns newline-delimited events and sends a ping every 15 seconds. Both accept `after` and a comma-separated `kinds` filter. Save the latest processed sequence for reconnects. A cursor outside the retained range requires resynchronization. Rebuild state from the REST resources before connecting again. The stream response disables buffering in proxies that honor `X-Accel-Buffering`.

`SIGTERM` and `SIGINT` stop execution admission, release long polls with the current execution state, close event streams, and drain storage before checkpointing the WAL. The upstream dispatcher has a shared two-second budget to persist validated replies and close HTTP sessions. Upstream executions still active after the drain become `unknown` with reason `hub_shutting_down`. On restart, unfinished upstream executions become `unknown` and pending node executions remain available for bridge reconciliation.

## Back up and restore

```sh
efferian-hub sqlite-snapshot --state-dir ./hub-state --out ./hub-backup.sqlite3
```

The snapshot command can run while the Hub is serving. It checks the stored Hub ID and writes a consistent SQLite copy with mode `0600` and atomically publishes it at an unused path. Back up `hub.master.key` separately. Restore the snapshot to `hub.sqlite3` in a private state directory with mode `0600` on the database and its original master key with mode `0400` or `0600`. Use a fresh destination or clear stale SQLite sidecars while the Hub is stopped. A restore also restores the access and revocation state from the time of the snapshot.

## Recover administrator access offline

Stop the Hub first, then mint a fresh unrestricted token for an existing active global administrator.

```sh
efferian-hub admin create-token --state-dir ./hub-state --principal admin --out ./hub-recovery.token
```

With the default quota of 64 active tokens per principal, pass `--max-active-tokens-per-principal 65` for this command if all 64 remain active. Restart with the original quota, authenticate with the recovery token, and revoke lost tokens through `POST /v1/tokens/{id}/revoke`. Use the same `--config` or page budget as serve if the database has grown past the default 4 GiB limit.
