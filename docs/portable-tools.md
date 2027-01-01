# Test a portable tool revision

An operation describes what to run. A deployment supplies the settings that vary across installations. The CLI checks the files locally, asks the Hub for a plan and stores fixed revisions. **Only run `test` when you intend to execute the example.** It uses real credentials and can change external systems. A prepared file gives no permissions.

## Check the example offline

From a [built checkout](../README.md#build-from-a-clean-checkout), run the check with no server or login.

```sh
export PATH="$PWD/target/debug:$PATH"
efferian check -f docs/examples/portable/deployment.yaml -o json
```

The [deployment](examples/portable/deployment.yaml) supplies an inventory URL, working directory, Python interpreter and shared account name. [Stock](examples/portable/stock.yaml) binds `sku` to a GET path segment. [Summary](examples/portable/summary.yaml) passes a [nested example](examples/portable/summary.example.json) to a [script](examples/portable/summary.py) on stdin. The report shows the resolved paths, runtime, output limits and deferred checks. The authoring machine needs neither interpreter nor target directories.

In a copy of the example directory, change `name: sku` to `name: item` in `stock.yaml`. The next check fails for `stock` at `/candidate/definition/spec/path_segments/1/name`. The input schema promises `sku` only. Planning and staging apply the same check on the Hub.

## Run on two Nodes

This Linux walkthrough uses one fresh Hub, two separately registered Nodes and a loopback inventory server. Use a fresh Bash shell, the same built checkout, `curl`, `jq` and Python 3 with `/usr/bin/python3` pointing to its versioned executable. Leave loopback ports 8080 and 8088 free. Run the blocks in order in the same shell. The demo keeps its files in a private directory for inspection. It deliberately allows one loopback address for managed HTTP.

### Start the services

```bash
set -euo pipefail
umask 077
export PATH="$PWD/target/debug:$PATH"
demo=$(mktemp -d)
cp -R docs/examples/portable "$demo/source"
cd "$demo"
printf 'Demo directory: %s\n' "$demo"
export EFFERIAN_CONFIG_DIR="$PWD/cli"
hub=http://127.0.0.1:8080
efferian-hub init --state-dir hub --admin-token-out admin.token
EFFERIAN_HUB_ALLOWED_EGRESS_CIDRS=127.0.0.1/32 \
  efferian-hub serve --state-dir hub >hub.log 2>&1 &
hub_pid=$!
token=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
REPORT_TOKEN="$token" python3 source/stock_server.py >inventory.log 2>&1 &
inventory_pid=$!
curl --noproxy '*' -fsS --retry 5 --retry-connrefused "$hub/v1/health"
efferian auth login --context demo --hub "$hub" --token-file admin.token
efferian status -o json >status.json
hub_id=$(jq -er .admin_status.hub_id status.json)
history_id=$(jq -er .admin_status.history_id status.json)
printf '%s\n' "$hub_id" "$history_id"
```

Check both IDs against the installation before enrolling. Create a disposable [shared credential](#shared-credentials) for the report. The Node injects its `token` entry as `REPORT_TOKEN` into the script process. Keep the token out of the source files.

```bash
ACCOUNT=$(printf '{"kind":"secret_kv","entries":{"token":"%s"}}' "$token") \
  efferian account put report-reader --shared --secret-from env:ACCOUNT
unset token
efferian account get report-reader --shared -o json
```

### Enroll and bind both workers

Give each Node a different directory and interpreter path. Only the two deployment files change. Both use the same operation files, schemas, examples and script. The `stock` tag and the explicit ID have to match.

```bash
for label in a b; do
  efferian node enroll "node-$label" --tag stock >"$label.ticket"
  efferian-node enroll --state-dir "node-$label" --hub "$hub" \
    --hub-id "$hub_id" --history-id "$history_id" --token-stdin \
    <"$label.ticket" >"$label.registration"
  id=$(sed -n 's/^node_id=//p' "$label.registration")
  test -n "$id"
  mkdir "worker-$label"
  printf '8088\n' >"worker-$label/stock.port"
  python=/usr/bin/python3
  if [ "$label" = b ]; then python=$(readlink -f "$python"); fi
  sed -e "s|node_0123456789ab7def8123456789abcdef|$id|" \
      -e "s|/srv/worker-a|$PWD/worker-$label|" \
      -e "s|/usr/bin/python3|$python|" \
      source/deployment.yaml >"source/$label.yaml"
  EFFERIAN_NODE_ALLOWED_EGRESS_CIDRS=127.0.0.1/32 \
    efferian-node serve --state-dir "node-$label" \
    --allowed-cwd-root "$PWD/worker-$label" >"node-$label.log" 2>&1 &
  echo "$!" >"$label.pid"
done
a=$(sed -n 's/^node_id=//p' a.registration)
b=$(sed -n 's/^node_id=//p' b.registration)
efferian node list -o json
```

### Inspect the plan and store each revision

Plan against the current catalog before each stage. Review the resolved targets, code digest, account version and budgets. Staging A first creates version 1 for both tools. Staging B changes the fixed registrations and creates version 2. Neither step calls the inventory server or starts the script.

```bash
efferian plan -f source/a.yaml --out a.plan.json
efferian stage -f source/a.yaml --plan a.plan.json --out a.prepared.json
efferian plan -f source/b.yaml --out b.plan.json
efferian stage -f source/b.yaml --plan b.plan.json --out b.prepared.json
jq '.entries[] | {slug,tool_id,tool_version,pins}' a.prepared.json b.prepared.json
```

### Review and publish a profile

The [profile file](examples/portable/reports.yaml) lists two public names in presentation order. Plan A after staging B. Check the revision numbers, Node IDs, paths and script hash in the report. The planned tools still point to A.

```bash
efferian profile plan -f a.prepared.json --profile source/reports.yaml \
  --out a.release.json -o json | tee a.review.json
jq '.diff.revisions[] | {tool_version,node_ids,details}' a.review.json
```

Once the report matches your intent, publish A. Repeating that request returns the same edition. Review B against A before switching.

```bash
efferian publish -f a.prepared.json --plan a.release.json -o json | tee a.issued.json
first=$(jq -er .edition_id a.issued.json)
efferian publish -f a.prepared.json --plan a.release.json -o json | \
  jq -e --arg id "$first" '.outcome == "unchanged" and .edition_id == $id'
efferian profile plan -f b.prepared.json --profile source/reports.yaml \
  --out b.release.json -o json | tee b.review.json
jq '.diff.bindings, .impact' b.review.json
```

Check that the targets move to B. The first edition remains readable by its ID after the change.

```bash
efferian publish -f b.prepared.json --plan b.release.json -o json
efferian profile get reports --edition-id "$first" -o json
```

Publication does not run either tool or issue grants. See [Profile editions](profile-editions.md) for mixed deployments, conflicts, archive retention and disabling a profile.

### Run the four explicit tests

Check for `ready` before sending work. The loop waits until both Nodes finish syncing. The first pair below intentionally uses version 1 after version 2 was stored.

```bash
for node in "$a" "$b"; do
  until efferian node get "$node" -o json | jq -e '.live_status == "ready"' >/dev/null; do
    sleep 0.2
  done
done
efferian test -f a.prepared.json --tool stock --node "$a" -o json >a.stock.json
efferian test -f a.prepared.json --tool summary --node "$a" -o json >a.summary.json
efferian test -f b.prepared.json --tool stock --node "$b" -o json >b.stock.json
efferian test -f b.prepared.json --tool summary --node "$b" -o json >b.summary.json
jq '.payload.body | fromjson' a.stock.json b.stock.json
jq '.payload.value' a.summary.json b.summary.json
id=$(jq -er .execution_id a.summary.json)
efferian execution get "$id" -o json
efferian execution get "$id" --sensitive -o json
```

Expect `available: 7` for A1. Each summary makes two requests and returns `total: 20`, `warehouse: "north"` and `location` of `worker-a` or `worker-b`. The four tests make six inventory requests. Reading the result again does not repeat the action. The first read shows `access: withheld`. The sensitive read includes the JSON value and diagnostics in separate fields.

Stop the demo services when finished. Keep the generated credentials, state and captured results private.

```bash
kill "$(cat a.pid)" "$(cat b.pid)"
wait "$(cat a.pid)" "$(cat b.pid)"
kill "$hub_pid" "$inventory_pid"
wait "$hub_pid"
wait "$inventory_pid" || true
```

## Authoring rules

The deployment lists `operations` in order and defines a `bindings` map. A managed operation needs a unique `name` (a lowercase slug), a nonblank `description`, `input` and `example` files, `runtime_ms`, `max_output_bytes` and exactly one action. It may add `annotations`, `selector` and an appropriate shared `account`. Relative file names resolve from the file containing the reference. The CLI reads regular UTF-8 files and preserves the exact script text. The same deployment can include [upstream references](profile-editions.md#prepare-a-reference) with their own fields.

- Use one YAML document per file. Unknown fields, duplicate keys, anchors, aliases, merges, tags and template substitutions are rejected. Use ordinary JSON for schema and example files. Duplicate JSON object keys are invalid. Integer literals without a decimal point or exponent must fit signed/unsigned 64-bit integers (`i64`/`u64`), and floating-point literals must preserve their exact decimal value under IEEE-754 `f64` shortest-roundtrip formatting (with integer-valued float literals in `[i64::MIN, 2^64)` and `|v| >= 2^53` matching their exact 64-bit integer value); represent arbitrary-precision decimals as strings.
- Supply `node_ids` in the deployment or a `selector` on the operation. Examples are `{kind: tag, tag: stock}` and `{kind: fixed, node_ids: […]}`. Without explicit IDs a tag selects all matching, non-revoked registrations, including offline Nodes. With both, every explicit ID must match. The Hub freezes a sorted set of 1–64 different IDs. Each operation has one set of resolved paths and credentials for the whole selection.
- The fields `program`, `interpreter`, `cwd`, `base_url`, `host`, `user`, `known_hosts_file`, `identity_file` and `account` are names in `bindings`. Each resolves once to a complete value. Use absolute target paths, except that a command program may also be a name on the Node's fixed search path. The Node enforces its own working directory and SSH root policies. It does not install interpreters or dependencies.
- The input schema must declare `"type": "object"` at the root. The CLI and Hub check the example object with JSON Schema Draft 2020-12 as a single self-contained schema resource (an optional root `$schema` and root `$id` are allowed; nested `$schema` or embedded `$id` subresources, non-local references, and legacy Draft-07 / Draft 2019-09 `dependencies`, `additionalItems`, `$recursiveRef`, and `$recursiveAnchor` keywords are rejected). `format` is an annotation. Regular expressions in `pattern` and `patternProperties` use a deterministic linear-time engine (no lookaround, backreferences, inline flags, word boundaries (`\b`/`\B`), empty character classes remaining after regex simplification, or internal anchors; `.` excludes `\n` only and matches `\r`, U+2028, and U+2029) bounded to at most 512 raw bytes, 16 ECMA-262 shorthand/control/Unicode-property escapes (`\s`, `\S`, `\d`, `\D`, `\w`, `\W`, `\c`, `\p`, `\P`), a 16 KiB compiled NFA, a 24 KiB deterministic DFA (forward for start-anchored patterns; forward, full reverse, and top-level concatenation prefix reverse DFAs otherwise; at most 512 states, 16 KiB determinization, and 64 KiB runtime lazy DFA cache), a 24 KiB literal prefilter DFA with at most 4 ambiguous inner-literal splits for unanchored patterns, a 48 KiB one-pass DFA for capturing patterns, and at most 32 `pattern` or `patternProperties` entries per schema. Schemas are also bounded to at most 2 `patternProperties` per object, 32 entries in non-string `enum` lists (lists containing only strings and `null` are bounded by the node limit, and single-item `enum` lists carry zero costly weight), unique string entries in `required` and `dependentRequired` with at most 128 `dependentRequired` pairs per object (each empty `dependentRequired` list counts as one pair), `uniqueItems: true` requiring an integer `maxItems <= 64` on the same schema node, 8 weighted per-value/per-key costly evaluations per JSON type (`contains`, `required` lists over 32 keys, small non-string `enum` of 2–8 items, and `dependentRequired` up to 16 pairs weight 1; `pattern` and `patternProperties` entries weight 3; object/array or >8-item non-string `enum`, integer `multipleOf`, and `dependentRequired` over 16 pairs weight 4; fractional `multipleOf` and `uniqueItems` weight 5), `not` nesting depth 4, 4 `unevaluatedProperties`/`unevaluatedItems` evaluations per instance at any depth, 512 compile-time expanded `unevaluatedProperties`/`unevaluatedItems` subschema nodes / 256 KiB of expanded compile bytes / 32 expanded cloned `patternProperties` regex pools, 1 MiB of extra cloned annotation, negation, `const`/`enum`, or discriminator bytes, evaluation fan-out 32 at every nesting depth up to 64 (accounting for `unevaluatedProperties`/`unevaluatedItems` annotation re-walks), 4,096 JSON nodes, and 1 MiB of cumulative JSON Pointer locations (including any root `$id` base URI). Schemas with reachable `anyOf` or `oneOf` report example or argument schema violations at `/candidate/example` or `/arguments`. A textual argument must have a direct entry in the root `properties` and `required` lists and explicitly allow only string, number, integer or boolean types. A successful example alone cannot establish that guarantee. An `arg_json` body requires a declared, required property and accepts any type allowed there, including null.
- For command arguments, SSH arguments, HTTP path segments, headers and query entries, use `{kind: literal, value: text}` or `{kind: arg, name: sku}`. No secret bindings are allowed in those fields. Supply `env` at operation level for commands or scripts only. Its values are `literal` or `secret` bindings. Dynamic arguments cannot populate the environment.

| Action | Fields and behavior |
| --- | --- |
| `command` | `program`, `cwd`, `io` and optional `args`. The Node starts the program directly. |
| `script` | `file`, `interpreter`, `cwd`, `io` and optional `args`. The Hub stores the code. The Node runs a private temporary script. |
| `http` | Uppercase `method`, `base_url` and `path_segments`, plus optional `headers`, `query` and `body`. Use `literal_text` or `literal_json` with `value`, or `arg_text` or `arg_json` with `name` for the body. The Node performs the request in process. |
| `ssh` | `host`, `port`, `user`, a literal `command` token, optional `args`, `known_hosts_file` and exactly one of `identity_file` or a shared `account` at operation level. Using a file requires `allow_identity_file` and an owner-only (`0400` or `0600`) single-link private file on the Node. |

For commands and scripts choose `io: text` to pass arguments with closed stdin. SSH also has closed stdin. Choose `io: json` with no user arguments to send the entire example as a single compact JSON object followed by EOF, without a newline. A successful write into the pipe cannot prove that the program consumed the bytes.

### Shared credentials

The CLI reads a complete JSON secret via `--secret-from env:NAME` or `--secret-from file:PATH` (an owner-only `0400` or `0600` single-link regular file; the file itself must not be a symlink). Use `secret_kv` with `entries` and reference individual keys from `env`, as in the walkthrough. HTTP uses `http_auth` and SSH uses `ssh_key`. See `AccountSecretPayload` in the [OpenAPI document](../contracts/openapi-hub.json) for the shapes. Only metadata can be read back. The preparation commands never create accounts.

To rotate, read the current metadata with `efferian account get SLUG --shared` and supply both `--account-id ID` and `--secret-version N` to `account put`. The ID and kind are fixed. Matching material at the expected version returns `unchanged`. A stale expectation conflicts, including after a lost response. Read metadata again before deciding on another write. After rotation, repeat plan and stage. The new secret version changes the account pin even when the tool definition stays the same.

Keep secrets out of bindings, literals, examples and code. Only run reviewed programs. The Node clears the inherited process environment, but a program can print secrets, write files or contact other hosts. [Managed HTTP egress settings](hub-operations.md#node-settings-and-restart) do not sandbox code. Treat all output as sensitive.

## Limits and result interpretation

Each source file, REST request body, stored definition and resolved action has its own 256 KiB limit. The action includes code, paths, secrets and stdin. A deployment permits up to 1,024 operations and 16 MiB of source reads including repeated references. Plan and prepared files are each limited to 16 MiB. Maximum nesting depth is 64. A bridge frame must fit in 2 MiB after escaping and Base64 encoding. The SDK limits a JSON response to 8 MiB.

`runtime_ms` is between 1 and 86,400,000, subject to the Hub and Node limits. `max_output_bytes` is a raw byte budget B of at most 1 MiB. The Node drains stdout and stderr independently. Unused capacity on one stream cannot be borrowed by the other.

| Mode | stdout or body | stderr | Result |
| --- | --- | --- | --- |
| JSON, B ≥ 1 | B − floor(B/4) | floor(B/4) | One complete JSON value and separate diagnostics |
| Text or SSH | B − floor(B/2) | floor(B/2) | Two text prefixes |
| HTTP | B | 0 | Status and a body prefix |

A JSON process must accept all input, exit with code 0 and emit one complete UTF-8 JSON value (subject to the same duplicate-key, nesting-depth, and exact-number rules as schema and example JSON). A literal `null` is a value. A failed process has no `value`. Check `input_delivery_failed`, `output_too_large` and `invalid_output` separately. Extra bytes count even when the prefix is valid. HTTP success requires a 2xx status. An observed status survives a subsequent body read failure. Check `summary.body_truncation_reason` and the per-stream flags for incomplete output. No reliable status after a possible send can mean `unknown`.

A test prints its execution ID and, when available, the payload. `access` can be `none` for active or empty results, `withheld` for a metadata-only read, `available` with a payload, `lost` or `expired`. Loss and expiry do not change the execution outcome. The CLI waits once for up to 15 seconds. Only a successful test with any required result exits zero. For pending work, save the ID and use `execution get ID`. Adding `--sensitive` requests output. A successful read can report a failed or unknown action.

## API and retries

All six operations require a live Hub, a full human administrator and [both installation pins](hub-operations.md#verify-the-installation). The SDK checks identity against anonymous info before sending the first pinned request. See the [complete wire schema](../contracts/openapi-hub.json) and [Rust SDK examples](client-cli.md#use-the-rust-sdk).

| Method and path | Request and result |
| --- | --- |
| `GET /v1/accounts/{slug}?visibility=shared` | Read metadata without opening the secret. |
| `PUT /v1/accounts/{slug}?visibility=shared` | Send `expected`, `secret` and a fixed `target` of `{"kind":"managed"}` or `{"kind":"upstream","upstream_id":"…"}`. Create with `{"kind":"absent"}` or rotate with `kind: existing`, `account_id` and `secret_version`. |
| `POST /v1/tools/{slug}/plan` | Send a `candidate` with `kind: managed`, resolved definition, example, any explicit Node IDs and account pin. For `kind: upstream`, send the reference definition, selected contract digest and any account pin. Receive the current base, predicted change and fixed dependencies. |
| `PUT /v1/tools/{slug}` | Send that candidate with the reviewed `expected`, `pins` (same `kind`) and `proposed_version`. Get the stored ID, version, digest and actual pins. Creation returns 201, update or no change returns 200. |
| `POST /v1/tools/{slug}/test` | Send one exact revision, Node, request identity, any account pin and an arguments object. Active work returns 202. A terminal result returns 200 even if the action failed. |
| `GET /v1/executions/{id}` | Read one test. Defaults to `sensitive=false`. Returns 200 for active or terminal work. |

Planning and staging operate on the whole deployment in order. The CLI checks all candidates and the sizes of the expanded requests before the first tool PUT. Each PUT commits separately. If a response is lost, retry stage with the original plan, unchanged inputs and a fresh `--out` name. The Hub can return the same current revision. A different intervening change can return `409 revision_conflict`. Replan and review the new targets before continuing. A change to code, a path or a fixed target changes the definition. An example-only change requires fresh files but leaves the stored definition unchanged.

Both local artifacts use a relative deployment path and include fingerprints, IDs, budgets and versions. Neither contains the example, script body or secret material. The CLI writes a new file atomically with mode `0600` and refuses to replace an existing path. Fingerprints detect changes but do not authenticate the author. Keep the sources and artifacts under trusted control.

Each plan and prepared entry requires a `review_digest` for the [fields displayed during profile review](profile-editions.md#review-and-publish). The prepared file also requires a `prepared_digest` covering the whole deployment. If the Hub collects a staged revision before it is used, repeat plan and stage. The previous request cannot recreate it under another version.

Both execution operations accept `wait_ms` from 0 to 25000 and default to 0. The CLI creates a new UUIDv7 request ID per explicit test and never retries the POST. On an uncertain response keep the request ID. **Running the CLI test again asks for another execution.** A direct client can resubmit the exact original request with the same history, caller and request ID, changing only the wait. An accepted matching request returns the recorded execution under current permissions. Changed arguments, revision, target or account pin conflict with that key. New keys must be at most 24 hours old and no more than five minutes ahead of Hub time.

Only managed revisions support tests. This build has no grant management, profile invocation, general execution list, lookup by request key, cancellation endpoint or MCP service. It never switches a test to a newer revision or another Node.
