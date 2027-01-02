# Running an Efferian Hub

## Manage a local installation

Use the [local walkthrough](../README.md#start-a-local-installation) for a Hub and optional Node owned by the current Linux user. Use [standalone services](#initialize-and-serve) in separate directories for custom settings or manual administration. Keep the matching binaries together. A local installation has no supervisor or automatic boot service. The CLI starts independent processes, and a later `local up` can start a missing process with the same data.

The CLI stores the installation in `local/` under its [configuration directory](client-cli.md#manage-local-services). Protect that directory, its parents and any mount aliases. Use mode `0700` for directories and `0600` for managed files and sockets. Keep `owner.token`, both service directories and `local.json` together at their original path. Never edit the record, remove locks or run a standalone service on managed state. The installation relies on a trusted OS user, filesystem and binaries. Code running under this user can read the credentials.

The Hub serves the same API on loopback TCP and `hub.sock`. The managed Node and `--local` clients use the private socket for API traffic and the bridge. Only the Unix sockets support local control. The managed Hub allows up to 128 TCP connections and 64 Unix connections independently. Both listeners share the API request limits.

Keep the absolute paths through `local/hub.sock` and `local/node.sock` short enough for the OS. On Linux each path can use at most 107 bytes. Startup refuses an occupied socket name and can replace a stale socket after verifying ownership. When a port is busy the CLI leaves its listener alone. If initialization already created the installation, free the configured port and repeat `local up`. Otherwise choose a free port at initialization.

### Stop and resume

`efferian local down` temporarily closes admission of new executions while the Hub checks accepted work, pending dispatches and bridge sessions. New tests receive `503 admission_closed`. Authorized replays can still retrieve their original execution. A temporary registration or ticket exchange refusal returns `503 overloaded` with `retryable=true`, or WebSocket close code `1013` after Upgrade. A refused exchange leaves its ticket unspent.

The managed Node must be connected at the same session epoch and have no work, undelivered results or unacknowledged receipts. Any additional Node connected to the Hub also blocks `local down` with `node_unavailable`. The CLI never stops another Node. A busy or unverifiable installation refuses the stop. Check `admission` in the report. Before a decision, the Hub can reopen admission on refusal or after a 30-second check expires. Let pending work and acknowledgments finish before retrying. Do not resubmit a test to check its outcome.

After the decision, admission stays closed. The Node closes first, then the Hub. Each service records its own completion before releasing its lock. A Hub without a managed Node can stop after its own checks. A successful `down` preserves data, credentials and history. Repeating it on an absent or stopped installation is safe. A `checkpoint_incomplete` warning on a stopped Hub means a reader prevented a full WAL checkpoint. Preserve the SQLite sidecars.

If a command times out or the terminal closes, run `efferian local status -o json`. Startup and shutdown allow up to 45 seconds per service step. A lost reply alone proves neither failure nor success.

| Observation | Action |
| --- | --- |
| `starting` or `stopping` | Allow the current operation to finish and check again. |
| `busy`, `dispatch_pending` or `receipts_pending` | Wait for work, dispatch or acknowledgment, then retry. |
| `node_unavailable` on `local down` while `state` is `ready` | Check connected sessions with `efferian --local node list --all` (using the same `--config-dir` if set), disconnect extra Nodes, then retry `local down`. |
| `interrupted` | Follow `next`. When offered, repeat `local down` to recheck or finish. Use `local up` to resume service. |
| `verification_failed` after the Node stopped, with `next` set to `local up` | The Hub can no longer verify the original stop decision. Resolve the storage problem, run `local up`, then start a fresh shutdown. |
| `reopening` phase or a missing completion record after a service exited | Complete `local up` before another shutdown. Admission stays closed until the expected services are ready. |
| `owner_unavailable` | Check the original owner credential. Adding the managed Node requires an unrestricted administrator even when a service principal can enroll other Nodes. The CLI does not mint a replacement credential. Status, restart and shutdown of existing services use local control. |
| `enrollment_uncertain` | An exchange may have succeeded. Check the original Node files and the Hub registration. Use `local up` with the complete original files to prove ownership. Never guess by name or repeat the exchange. |
| `conflict` or `incomplete_init` | Verify paths, permissions, service ownership and installation identity. Preserve partial files for inspection. Use a fresh configuration directory for an independent installation. |

Signals and service crashes can interrupt accepted work. They cannot certify a clean `local down`. Inspect the execution record before taking further action. Restarting local services preserves the existing history. The [snapshot restore procedure](#back-up-and-restore) creates a separate recovery history.

## Initialize and serve

Run `make build` from the repository root and add `target/debug` to your `PATH`. Use a private working directory outside the checkout. The [standalone walkthrough](../README.md#run-a-standalone-hub) sets one up.

```sh
umask 077
efferian-hub init --state-dir ./hub-state --admin-token-out ./hub-admin.token
efferian-hub serve --state-dir ./hub-state
```

The default administrator is `admin`. The Hub listens on `127.0.0.1:8080` by default. Serve and offline administration take an exclusive `hub.lock` and require an existing database and matching master key. The state directory is private (`0700`). Init creates the key and token with mode `0600`. The Hub also accepts an owner-only key with mode `0400`. Keep the token and master key in protected storage.

Omit `--admin-token-out` or pass `-` to receive a token on stdout once. Choose an unused output path in a trusted, writable directory. Init prepares the database and checks the page budget before publishing the master key, database and token in that order. If preparation fails for lack of pages, fix the budget and retry. A failure during publication can leave files behind. Keep those files for inspection. If the Hub reports completed initialization with failed token delivery, use [offline administrator recovery](#recover-administrator-access-offline).

## Verify the installation

Deploy the same build of the Hub, Node, CLI and SDK with fresh state, CLI configuration and Node registrations. The HTTP prefix is `/v1`. The API contract, WebSocket bridge, both SQLite databases and CLI config use version 2. An equal version number cannot detect every incompatible intermediate build. Never mix builds or reuse their files. There is no migration.

- Public `GET /v1/health` checks liveness. `GET /v1/info` returns `hub_id`, `history_id`, `contract_version` and the software `version`. `GET /v1/openapi.json` describes the available operations and credentials.
- Before a mutation or a shared account, execution, profile or upstream read, check anonymous info for contract 2 and the expected IDs. Verify the pair through a trusted channel on first contact. The Hub ID identifies the installation. Restarting keeps both IDs. Restoring a snapshot always starts another history.
- Send `X-Efferian-Contract: 2` on every protected request. Include `X-Efferian-Hub: <hub_id>` and `X-Efferian-History: <history_id>` on every mutation, enrollment exchange and bridge Upgrade, plus GET and HEAD for shared accounts, executions, profiles and upstreams. Other reads check supplied pins. For event reads send the Hub pin and omit the history header so the Hub can report cursor errors with current bounds.
- A missing or incompatible contract returns `426 incompatible_contract` and `Upgrade: efferian-v2`. Malformed headers and missing required pins return `400 invalid_input`. A different Hub or history returns `409 hub_identity_mismatch` or `409 history_changed`. Stop and verify the installation. Never substitute newly observed IDs automatically.
- Use an API bearer token for `GET /v1/me`. An unrestricted human administrator with a global admin grant can use `GET /v1/admin/status` to check both IDs, `mode`, `access_revision`, `history_floor_seq`, event positions and storage pressure.

The Hub rejects catalog writes when predicted or actual use would reach 75% of the SQLite page budget, or the change would exceed the [catalog limits](#catalog-retention). A `503 storage_pressure` leaves the rejected change unapplied. Check free disk space, the page budget and the catalog limits. Read-only planning and conditional writes that resolve to `unchanged` remain available.

At 85% of the SQLite page budget, the Hub reserves space for revocations and work already in progress. Creating principals, re-enabling disabled principals, adding allowed Node tags, issuing tokens or tickets through the API, exchanging tickets, registering new Node bridge sessions and accepting new tests are refused (`503 storage_pressure`, or WebSocket close `1013` on the bridge). A refused exchange leaves its ticket unspent. Check disk space and the configured `max_page_count` before retrying.

## Configure access

Serve, restore and offline token recovery accept a flat TOML file via `--config PATH`. Flags take precedence over environment variables, then TOML, then defaults. Each TOML key has an environment variable consisting of `EFFERIAN_HUB_` followed by the uppercase key. Use TOML arrays for `allowed_hosts`, `allowed_origins` and `allowed_egress_cidrs`. Use comma-separated values without empty elements or surrounding whitespace in flags and the environment.

| Setting | Default | Flag where available |
| --- | --- | --- |
| `state_dir` | Required | `--state-dir` |
| `listen` | `127.0.0.1:8080` | `--listen` |
| `allowed_hosts` | Loopback authorities for the bound port | `--allowed-hosts` |
| `allowed_origins` | `[]` | `--allowed-origins` |
| `max_active_tokens_per_principal` | `64` | `--max-active-tokens-per-principal` |
| `sqlite_synchronous` | `full` | |
| `max_page_count` | `1048576` | |
| `max_tcp_connections` | `2048` | |
| `max_pre_auth_in_flight` | `128` | |
| `max_app_requests` | `1024` | |
| `max_requests_per_principal` | `64` | |
| `max_control_requests` | `64` | |
| `max_node_concurrent_executions` | `64` (range `1..=1024`) | |
| `max_concurrent_waiters` | `512` | |
| `max_concurrent_waiters_per_principal` | `32` | |
| `max_runtime_ms` | `300000` (range `1..=86400000`) | |
| `max_catalog_bytes` | `67108864` | |
| `max_catalog_slugs` | `16384` | |
| `allowed_egress_cidrs` | `[]` | |
| `allow_insecure_http_egress` | `false` | |
| `max_event_streams` | `256` | |
| `max_event_streams_per_principal` | `8` | |
| `max_managed_agents_per_member` | `16` | |
| `max_managed_agents_per_orchestrator` | `256` | |
| `max_active_nodes_per_orchestrator` | `256` | |
| `max_pending_enrollments_per_issuer` | `64` | |
| `orchestrator_agent_token_ttl_ms` | `86400000` (max `86400000`) | |
| `orchestrator_enrollment_ttl_ms` | `900000` (max `900000`) | |

The Hub serves HTTP/1. For external access to a live Hub, terminate TLS at a trusted reverse proxy and forward an allowed Host authority. A non-loopback listener requires explicit, nonempty `allowed_hosts`. Match the authority exactly, including the port when sent (canonical ports `1..=65535` without leading zeros). Loopback defaults are `127.0.0.1:<port>`, `localhost:<port>` and `[::1]:<port>`. Health probes accept any syntactically valid Host. Origin checks apply whenever supplied. Use HTTP or HTTPS origins with no path. Default scheme ports are normalized. Forward the authorization and contract headers, both pins and HTTP/1.1 WebSocket upgrades.

Use `/v1/principals` and `/v1/tokens` for identity and token administration. Delegation stays within the caller's authority. A mutation that would remove the last active human administrator with a global admin grant returns `409 last_admin`. Disabled agents count towards quotas until removed. Omit `limits` for no additional target filter or send `[]` to exclude all targets. Nonempty target lists are unavailable. Only a live Hub accepts [catalog and test operations](portable-tools.md#api-and-retries) and [profile and upstream operations](profile-editions.md#http-operations). They require an unrestricted token of an active human administrator with a global admin grant, even for metadata reads. Managing grants, invoking profiles or external methods, general execution management and serving MCP remain unavailable.

### Preparing and testing tools

For managed tools, planning validates the example, the fixed or tagged registrations and the current shared credential on the Hub. A registered offline Node can be staged. Staging freezes the Node set for a managed action or the selected method contract for an upstream reference. Only explicit discovery sends requests to an external service. Account secrets and test output are sealed with the Hub key. Definitions, including script code, are stored in clear text. Keep credentials and sensitive literals out of them.

A test needs the selected Node in `ready` state. New work fails fast with `503 node_offline` or `429 node_busy` at the smaller of the Hub and Node execution limits. A wait of up to 25 seconds consumes a waiter slot. At either waiter limit, the Hub returns the current state immediately. Losing the HTTP connection or stopping the Hub does not cancel dispatched work. Each execution has a deadline of acceptance time plus the configured tool runtime and 30 seconds. A bounded sweep runs every 10 seconds. An execution proven not to have been dispatched finishes past the deadline as `failed` (`deadline_exceeded`, `effect_may_have_occurred: false`); an execution whose dispatch may have been sent or was interrupted by a Hub restart becomes `unknown`, with possible external effects. Late evidence does not replace this outcome.

Execution metadata is normally retained for 30 days. The Hub preserves active work and keeps terminal request keys through at least the deadline plus 24 hours and five minutes. Output normally expires after seven days and may be lost earlier under storage pressure. Inspect `access`, `summary` and `state` separately. [Restore](#back-up-and-restore) still requires empty catalog and execution tables.

### Catalog retention

The Hub can reclaim an unreferenced revision 24 hours after staging. An unchanged write or a plan leaves this deadline intact. Active editions retain their exact revisions indefinitely. Replacing or disabling an edition starts a 30-day archive period. Execution metadata, including a terminal test, holds its revision and any referenced edition until that metadata is removed. Events do not retain these bodies.

Cleanup runs in bounded passes. A deadline makes a body eligible for collection. An exact read may still succeed until collection. Retained editions keep their revisions, which can in turn prevent deletion of a revoked Node. After collection, an old edition ID returns 404. Removing a revision never resets its tool version or releases a name. The next stage needs the version from a fresh plan.

The Hub accounts for catalog use at startup and updates the totals on commit.

- `max_catalog_slugs` counts all tool, account, profile and upstream names, including reserved ones.
- `max_catalog_bytes` covers stored revision definitions, sealed secrets, edition bindings and dependencies, upstream URLs, modes, literal headers and cached catalogs. Each profile grant adds its stored string lengths plus 16 bytes. Global administrator grants are excluded.

Disabling a profile and revoking an upstream's `context_approved` (`true` to `false`) remain available under catalog pressure. Disabling archives the active edition, so it need not free any space immediately. Do not remove individual rows to free space.

## Enroll and run a Node

On the administrator host sign in to a live Hub. These examples use `jq` for the status fields. Check the reported Hub and history IDs before issuing a ticket.

```sh
umask 077
hub=http://127.0.0.1:8080
efferian auth login --context local --hub "$hub" --token-file ./hub-admin.token
efferian status -o json > ./status.json
hub_id=$(jq -er .admin_status.hub_id ./status.json)
history_id=$(jq -er .admin_status.history_id ./status.json)
printf '%s\n' "$hub_id" "$history_id"
efferian node enroll runner --tag linux --ttl 15m > ./enrollment.token
```

The CLI prints a command with both IDs on stderr. Transfer the one-time ticket securely and run that command on the Node host. For a Node on the same host, use the variables above. On a different host use the verified HTTPS endpoint reachable from that host. Supply `--ca-cert PATH` to both Node commands for a private CA. Plain HTTP defaults to loopback IPs and `localhost` resolving only to loopback. Use `--allow-insecure-http` only in a controlled environment.

```sh
efferian-node enroll --state-dir ./node-state --hub "$hub" \
  --hub-id "$hub_id" --history-id "$history_id" --token-stdin < ./enrollment.token
efferian-node serve --state-dir ./node-state
```

Enrollment prints the Node, Hub and history IDs. `--token-file` accepts a private regular file owned by the current user with a single link and mode `0400` or `0600`. Remove the spent ticket. Keep `node.token` and `node.sqlite3` under the private state directory. From the administrator host run `efferian node list -o json` or `efferian node get NODE_ID -o json`. A Node transitions from `syncing` to `ready` after reconciling its roster and receipts.

### Rotate a Node credential

Stop the Node. From the same administrator context mint a replacement ticket. On the Node use its existing state directory, ID pair and URL. The example uses the same host and variables as above.

```sh
efferian node reenroll runner > ./replacement.token
efferian-node enroll --replace --state-dir ./node-state --hub "$hub" \
  --hub-id "$hub_id" --history-id "$history_id" --token-stdin < ./replacement.token
efferian-node serve --state-dir ./node-state
```

Rotation preserves the Node ID and receipts. It needs the existing database and can replace a missing token file. If the Hub moved, also pass `--allow-hub-url-change` with the new URL and original IDs. Use `efferian node revoke NODE_ID` to revoke access. Removing a revoked Node checks all retained revisions, including superseded and disabled tools, plus execution and grant references. A reference blocks removal with `409 resource_in_use`. A racing registration change can require a fresh check and eventually return `503 overloaded`.

Before sending a ticket to `POST /v1/enrollment/exchange`, Node checks the anonymous info response. The request uses the ticket as bearer and a strict JSON body. Fresh enrollment sends `{"kind":"new"}`. Rotation sends `{"kind":"rotate","expected_node_id":"<node_id>"}` using the local registration. The Hub checks ticket purpose, history and target in the transaction before consumption. A mismatched intent leaves the ticket unused. If the connection fails after sending a request, verify registration on the Hub before requesting a fresh ticket.

### Node settings and restart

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

Run the Node under a dedicated OS user or in a container. Include any mount aliases for the state and ephemeral directories in `forbidden_roots`. Give each Node its own ephemeral directory. Serve locks it before cleaning its script and SSH subdirectories.

For managed HTTP, the Hub checks the URL and credential policy at preparation and execution admission. Only the Node resolves the target and checks the resulting addresses. Configure both sides to allow any required private or loopback CIDR. Destinations with credentials require HTTPS except for explicitly permitted loopback IP literals. Other plain HTTP destinations with credentials require `allow_insecure_http_egress = true` on both sides and must still pass address checks. Managed HTTP follows no redirects and ignores system proxies. These checks do not restrict networking inside a program or remote SSH command. Only run trusted tools, and enforce isolation at the OS or container boundary.

The Node holds `node.lock` through shutdown. It checks info before each bridge Upgrade. At startup it waits for a verified `HelloAck` before opening a database writer, recovering receipts and running cleanup. It does this once, before `RosterSync`. A transient link failure allows local actions to continue and receipts to be replayed. A different history, incompatible contract or invalid Node credential stops the process. Investigate before restarting it.

Node SQLite stores metadata only. Receipt retention covers the runtime from reservation, 30 seconds for completion and 24 hours for delivery. A rejection before reservation has a 24-hour window. Acknowledgment frees the pending slot and shortens retention to at most another hour. An active execution is never collected.

The Node reserves 30 MiB for pending raw output and 2 MiB for encoding one bridge frame, with up to three receipts awaiting acknowledgment. Losing output under this limit or on restart can set `loss_reason` to `ram_cap` or `node_restarted`. The Node never spools captured stdin, stdout or stderr to disk. A process still running when the Node dies has an unknown outcome. On orderly shutdown the Node stops its process groups and gives pending receipts a bounded delivery window.

## Streamable HTTP upstreams

Follow [the local discovery example](profile-editions.md) to register an endpoint. Its exact URL (including path and query), mode and literal headers identify the destination. Header names are case insensitive. Register a new destination and bind its own credentials for any change. Reads show the address without the query and a digest over the full destination. Never store credentials in the registration. Use a shared `http_auth` account bound to the exact upstream ID.

With `context_approved: true` the operator confirms that calls have no hidden shared context, such as a browser tab or a working directory selected by a previous caller. The Hub cannot infer this from discovery. Leave approval false until you have verified how the service isolates callers. You can still discover and stage tools. Planning and publishing a profile require approval for every selected upstream.

To change only `context_approved`, repeat `upstream add` with the full file, `--upstream-id ID` and `--config-version N` from the last read. A change advances both configuration and access revisions.

Explicit discovery uses stateless MCP 2026-07-28 over Streamable HTTP, with `server/discover` and paginated `tools/list`. The Hub checks the egress policy and credential, follows no redirects and never retries automatically. Allow only the required networks. The request sequence has 30 seconds, at most 512 pages and 512 methods, and cursors of at most 4 KiB. A JSON reply or single SSE event is limited to 2 MiB; an SSE response is also capped at 4 MiB total and 64 non-final frames. The stored catalog is limited to 1 MiB. A successful empty catalog removes all methods from discovery. Errors leave the previous complete catalog in place.

For `502 upstream_auth_failed`, verify the account and service. Check the service's protocol, reply and size limits on `502 upstream_invalid_response`. Verify connectivity and the egress policy on `502 upstream_unavailable` or `504 upstream_timeout`. The Hub never forwards a provider's raw error.

The Hub connects to upstream MCP servers only over Streamable HTTP. It never starts child processes for MCP servers or runs managed tools locally. For a stdio-only server, run a separate adapter alongside it, for example in a dedicated container, and register the adapter's Streamable HTTP endpoint as the upstream. Keep the server's credentials and filesystem access isolated from Hub state. To run managed tools on the same host as the Hub, enroll a separate Node.

## Resume events and stop the Hub

`GET /v1/events` returns a JSON page. `GET /v1/events/stream` sends newline-delimited frames and pings every 15 seconds. Pass `next_cursor` unchanged as `after`, with the same principal and `kinds` filter. A page may advance past hidden events. Its `head_cursor` describes the end of the read snapshot. Using the head can skip unread events. Save the position only after processing the corresponding page or frame. See [cursor handling](client-cli.md#resume-events) for resynchronization after a `410`.

Each new profile edition commits one `profile.published` event with the profile ID and an empty payload. Only unrestricted human administrators can read it. Use the edition ID from the publish response for an exact read. An unchanged retry or a disable emits no publication event.

Disable proxy buffering for event streams. The Hub sets `X-Accel-Buffering: no`. `SIGTERM` and `SIGINT` stop admission, close event streams, drain bridge connections and storage, and attempt a final WAL checkpoint.

## Back up and restore

Run a backup while the Hub is serving or stopped. Choose an unused path in a private directory. Protect an independent backup of `hub.master.key` separately from the snapshot.

```sh
efferian-hub sqlite-snapshot --state-dir ./hub-state --out ./hub-backup.sqlite3
```

The Hub creates a consistent SQLite copy, marks it as `snapshot`, checks integrity and publishes it with mode `0600`. Keep it standalone, without SQLite sidecars. Direct `serve` of a snapshot is rejected. Restore requires a matching 32-byte master key. Only snapshots with empty catalog and execution tables can be restored. This includes keeping accounts, bindings and upstreams empty. Principals, tokens, Node records and events may be present.

**Isolate the old installation first.** Stop the original Hub and Nodes. Remove external access, including proxies and tunnels to loopback. Keep the original snapshot unchanged. Use a new, nonexistent state directory under a trusted parent. The key path below assumes the separately protected key has been staged in a private location.

```sh
efferian-hub restore --snapshot ./hub-backup.sqlite3 \
  --state-dir ./recovery --master-key ./keys/hub.master.key \
  --admin-token-out ./recovery-admin.token
efferian-hub serve --state-dir ./recovery --listen 127.0.0.1:8080
```

- Restore checks the snapshot on a private copy. Used pages must stay below 75% of the configured SQLite page budget, including the recovery changes. Allow space for the copy and WAL. Use `--config PATH` for a larger budget.
- The Hub ID stays fixed. Each restore assigns a distinct history and sets `history_floor_seq` to the snapshot event head. Restored principals are disabled. Their grants are removed, and their API tokens, pending tickets and Node credentials are revoked.
- A separate `recovery-admin` receives a new token. Set `--recovery-admin-name NAME` if that name already exists. Verify the new history locally before [accepting the change](client-cli.md#accept-a-restored-history).
- Every restart retains `recovery` mode and requires loopback. Only local inspection of identity, status, principals, Nodes and events, plus recovery token management, is available. Enrollment, bridge, catalog, profile, upstream and test operations with current pins return `503 admission_closed`. There is no transition back to live operation.
- On a failed or uncertain publication, keep the target isolated. Never reuse a partially created directory. Retry from the original snapshot in another new directory. If the Hub reports a completed restore with failed token delivery, recover a token offline for the recovery administrator.

## Recover administrator access offline

Stop the Hub. Issue a new unrestricted token for an existing active human administrator with a global admin grant. For the recovery directory above use the recovery administrator.

```sh
efferian-hub admin create-token --state-dir ./recovery \
  --principal recovery-admin --out ./replacement-admin.token
```

For the initial installation use `--state-dir ./hub-state --principal admin` instead. If all 64 default token slots are in use, pass `--max-active-tokens-per-principal 65` for this command. Use the same page budget as serve. Restart with the original quota, sign in with the new token and revoke lost tokens by ID.
