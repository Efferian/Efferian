# Efferian CLI and Rust SDK

## Connect to a Hub

After starting a Hub, sign in with its API token. Use stdin or a private token file to keep the token out of the command line.

```sh
efferian auth login --context local --hub http://127.0.0.1:8080 \
  --token-file ./hub-admin.token
efferian status
efferian context list
```

The configuration directory comes from `--config-dir`, `EFFERIAN_CONFIG_DIR`, an absolute `$XDG_CONFIG_HOME/efferian`, or `$HOME/.config/efferian`, in that order. The CLI stores `config.toml` and each managed token with mode `0600` in a mode `0700` directory. The input file must be owned by the current user, have a single link and mode `0400` or `0600`. The CLI copies the token and leaves the input file in place. Commands that use a saved context can read a read-only configuration mount.

A successful login makes its context active and pins the Hub ID. Use `context use NAME` to change the active context, `--context NAME` to select one for a single command, and `context rm NAME` to remove a saved context. A context's name can be reassigned to another Hub after removing the old context.

For HTTPS with a private CA, pass `--ca-cert PATH` to login. The context stores a copy of the PEM bundle alongside its Hub ID and continues to trust the public WebPKI roots. Provide an updated bundle on the next login to rotate the CA, or use `--clear-ca-cert` to return to public roots only. The CLI, SDK and Node accept the same reverse-proxy path prefixes, such as `/efferian`, with a single slash between segments. Use `--allow-insecure-http` for intentional plaintext beyond loopback or when moving an existing context from HTTPS to HTTP.

Use `-o json` for scripts. Node enrollment, reenrollment, and `token create` write one credential and one newline to stdout, with instructions or IDs on stderr. Save their stdout to a private file. If writing a newly issued API token fails, stderr includes the token ID and its revocation command.

```sh
(umask 077; efferian node enroll lab-node --tag lab --ttl 15m > ./node.ticket)
```

The Hub can exchange a ticket for a node credential. The current Node binary only initializes TLS, and registered nodes appear offline. `node reenroll NAME_OR_ID` issues a replacement ticket and requires a human administrator's unrestricted token.

## Apply a catalog

Save this manifest as `efferian.yaml` to publish a managed command targeting a Node tagged `lab`. Calling it requires a ready Node. To execute a tool on the current Hub, publish an `upstream_ref` backed by a reachable MCP server.

```yaml
accounts:
  - slug: build-env
    visibility: shared
    secret:
      kind: secret_kv
      entries:
        CI_KEY: "env:CI_KEY"
tools:
  - slug: echo
    description: Print a message from the build Node.
    input_schema: {type: object}
    spec:
      kind: command
      program: /bin/echo
      args:
        - {kind: literal, value: hello}
      cwd: /tmp
      env:
        CI_KEY: {kind: secret, key: CI_KEY}
      account: build-env
      target_selector: {kind: tag, tag: lab}
      runtime_ms: 1000
      max_output_bytes: 4096
profiles:
  - slug: ci
    discovery_mode: full
    bindings:
      - public_name: echo
        tool: echo
```

```sh
# Supply CI_KEY through the environment.
efferian apply -f efferian.yaml --dry-run
efferian apply -f efferian.yaml --publish -o json
efferian context set-profile ci
efferian tools get echo
efferian call echo --json '{}' --wait-ms 15000
```

The manifest accepts one UTF-8 YAML document up to 256 KiB. Each top-level section is an optional list. Unknown fields and duplicate keys are errors. Fields follow the [Hub request schemas](../contracts/openapi-hub.json), with the following names and references.

| Section | Fields and references |
| --- | --- |
| `principals` | `name` and the principal PUT fields. Use `owner` and `managed_by` with principal names in place of IDs. Omission uses the caller's defaults. For administrators, both defaults are empty. A Member defaults both fields to itself when creating an agent. An orchestrator defaults the manager to itself and leaves the owner empty. Explicit `null` requests no parent where permitted. Repeat the original kind and parent assignments for an existing agent, whose assignments are immutable. |
| `upstreams` | `slug`, `url`, optional `headers` and optional `discover_account`. The latter accepts an account reference. The Hub supplies MCP transport headers such as `Accept` and `MCP-Protocol-Version`. Apply rejects those names in upstream headers and in custom authentication headers on upstream-specific accounts during preflight. |
| `accounts` | `slug`, `secret`, optional `visibility` (defaults to `private`), optional private `owner` by principal name (defaults to the caller), and optional `upstream` by slug for upstream HTTP credentials. |
| `account_bindings` | `principal` (`me`, a name, or `{name: me}` for a principal literally named `me`), `upstream` by slug, and an `account` reference. |
| `tools` | `slug` plus fields of a tool definition. Use `spec.upstream` by slug for an upstream tool, and `spec.account` or `spec.shared_account` by slug for static shared credentials. Managed tools need a description and an object input schema. Upstream tool schemas come from discovery. |
| `profiles` | `slug`, `discovery_mode`, and `bindings` in their intended order. In each binding use the `tool` slug in place of its ID. Omit `tool_version` to use that tool's current version, or set it to pin a version. |
| `grants` | `principal` by name, `capability`, and `scope`. Use `{scope_kind: global}` or `{scope_kind: profile, profile: ci}`. The `admin` capability requires global scope. |

An account reference can be a slug for a private account owned by the caller, or a map such as `{slug: build-env, visibility: shared}`. A private reference may include an `owner` by name. Reference existing resources and resources declared in the file by name or slug. Fixed target selectors and `fixed_node_id` take Node IDs. A fixed Node must exist and have an active credential record. It may be offline. A tag selector can match zero Nodes at apply time.

Resolve secret values with `env:NAME` or `file:PATH`. The CLI reads files relative to the manifest using the same private-file checks as login, and preserves bytes including final newlines. Write bearer files with `printf '%s'` when using a file reference for a bearer value. When reading the manifest with `-f -`, use absolute paths for any file references.

`--dry-run` validates local input, resolves references and checks fixed nodes using read-only requests. A restricted token can preview resources it can read. The Hub authorizes each write and checks deployment-specific limits and the selected revisions when applying the manifest. A normal apply upserts principals, upstreams, accounts and bindings, refreshes missing upstream discovery caches, then upserts tools and profiles. `--discover` forces discovery refresh. `--publish` publishes the profile drafts before grants are applied. An explicit binding list replaces that profile's draft bindings. Top-level resources omitted from the manifest are kept.

Apply reports Hub outcomes of `created`, `updated`, or `unchanged`. If a request fails, it reports the operations completed before the failure. Retry the same input after resolving the error. Reapplying an identical definition, edition, or secret preserves its current version. A Member can apply personal accounts and bindings for upstreams visible in `status`, and can declare agents they own as allowed by the Hub.

In the apply report, account resources are named `private/OWNER/SLUG` or `shared/SLUG`. Grant resources are named `PRINCIPAL/CAPABILITY/global` or `PRINCIPAL/CAPABILITY/profile/SLUG`. Failed operations use the same names. Only administrators and members can apply accounts and account bindings. A service orchestrator can apply the agents it manages.

## Work with tools, executions and events

Use `efferian --help` and `efferian <command> --help` for command-specific flags. The `node`, `upstream`, `account`, `tool`, `profile`, `principal`, `token`, and `grant` groups manage Hub resources. For a Member, `account bind UPSTREAM --bearer-stdin` saves and binds a personal HTTP bearer for a visible upstream. `account unbind UPSTREAM` removes the binding.

`tools` lists visible published tools. It accepts `--profile`, `--search`, and page flags. Most lists return one page by default. Pass the cursor as `--cursor` for the next page, or use `--all` to collect all remaining pages.

`call` and administrator `tool test` take either one `--json` object or repeated string-valued `--arg key=value` flags. They accept `--async` or `--wait-ms` with a value from 0 to 25000. If both are omitted, the Hub chooses the default wait. A pending invocation prints its execution ID and exits successfully. A terminal invocation exits successfully for `succeeded`, with result availability and upstream error flags reported in the output. A `503 node_offline` response confirms that the Hub did not admit the invocation. If a response is lost, the CLI reports the request ID. If the Hub confirms the invocation and the CLI cannot write the response to stdout, stderr includes both the execution ID and the request ID. Reuse `--request-id UUIDv7` with the same inputs to reconcile the invocation.

```sh
efferian execution list --state running
efferian execution get "$execution_id" --wait-ms 20000
efferian execution get "$execution_id" --raw
efferian execution cancel "$execution_id"
efferian events --follow=false --after 0 --limit 50
efferian events --after "$next_seq" --kinds execution.finished,profile.published
```

`execution get --raw` prints the stored result as JSON and returns an error when the result is denied, expired, or unavailable. A one-shot event query returns a JSON page. Carry forward its `next_seq` even when `items` is empty. Follow mode writes one JSON event envelope per line. If the retained history no longer covers the requested cursor, the CLI prints the available bounds and exits. Refresh your view of the REST resources or explicitly choose a new cursor.

For `token create --ttl`, the CLI calculates the absolute expiration using local wall-clock time. When working close to a server-enforced maximum TTL, allow for clock skew. An explicit `--expires-at-ms` supplies the absolute time directly.

## Embed the Rust SDK

`packages/efferian-client` is an async crate for the entire Hub API. It uses an HTTP client with its own ring-backed TLS configuration. A host application can keep its existing process-wide TLS provider. The crate re-exports the shared protocol types.

```rust
use efferian_client::{ApiToken, ClientError, HubClient, ProfileToolQuery};
use efferian_client::protocol::HubId;

async fn list_tools(
    url: &str,
    hub_id: HubId,
    api_token: ApiToken,
) -> Result<(), ClientError> {
    let client = HubClient::builder(url).hub_id(hub_id).build()?;
    let client = client.with_api_token(api_token);
    let page = client
        .list_profile_tools("ci", &ProfileToolQuery::default())
        .await?;
    for tool in page.items {
        println!("{}", tool.public_name);
    }
    Ok(())
}
```

Use `ca_cert_pem` to add private trust roots. `with_api_token` derives a client with its own credential while sharing the connection pool. `ClientError::problem()` exposes a typed Hub problem with its code, HTTP status, trace ID, retryability, and extensions. Use `events` for paged reads and `stream_events` to consume event, ping, and resync frames. Node enrollment exchange accepts an `EnrollmentToken`; `bridge_connect` takes a `NodeToken` and opens a verified WebSocket for the caller to drive.
