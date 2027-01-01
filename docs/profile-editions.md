# Publish a reviewed profile edition

A profile gives exact tool revisions public names and an order. Stage the revisions, then review the **whole next edition**. A profile plan stays on your machine. The Hub never reserves the name or saves a draft. Publishing switches one profile atomically and records the author. It neither runs tools nor grants access.

Use the [two-Node example](portable-tools.md#review-and-publish-a-profile) for managed tools. The following example publishes a reference to a method on an external server. Only `upstream discover` contacts that server. You can combine both kinds in one deployment.

## Discover a local service

Start in a [built checkout](../README.md#build-from-a-clean-checkout) with Bash, Python 3, `curl`, `jq` and free loopback ports 8080 and 8091. Use a fresh shell and run the blocks in order. The [example server](../tests/profiles.py) offers two pages of methods, requires a disposable bearer token and has no execution endpoint. The Hub allows loopback egress explicitly for this demo only.

```bash
set -euo pipefail
umask 077
repo=$PWD
export PATH="$repo/target/debug:$PATH"
demo=$(mktemp -d)
cd "$demo"
printf 'Demo directory: %s\n' "$demo"
export EFFERIAN_CONFIG_DIR="$PWD/cli"
hub=http://127.0.0.1:8080
efferian-hub init --state-dir hub --admin-token-out admin.token
EFFERIAN_HUB_ALLOWED_EGRESS_CIDRS=127.0.0.1/32 \
  efferian-hub serve --state-dir hub >hub.log 2>&1 &
hub_pid=$!
token=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
JOBS_TOKEN="$token" python3 "$repo/tests/profiles.py" --serve >catalog.log 2>&1 &
service_pid=$!
curl --noproxy '*' -fsS --retry 5 --retry-connrefused "$hub/v1/health"
efferian auth login --context demo --hub "$hub" --token-file admin.token
```

Review the exact URL, any literal headers and the service that receives a credential. Keep secrets out of the URL and registration file.

Set `context_approved: true` only after confirming that calls do not depend on hidden state shared across callers. For example, a service that uses one browser's current tab for everyone would let one caller change what another caller sees. The Hub cannot verify this property. Leave the flag `false` if unsure. You can still discover and stage tools. This example uses a service with no shared caller context.

```bash
cat >ci.yaml <<'YAML'
url: http://127.0.0.1:8091/mcp
registration_mode: streamable_http
context_approved: true
YAML
efferian upstream add ci -f ci.yaml
efferian upstream get ci -o json >destination.json
upstream=$(jq -er .upstream.upstream_id destination.json)
ACCOUNT=$(printf '{"kind":"http_auth","auth":{"kind":"bearer","token":"%s"}}' "$token") \
  efferian account put ci-reader --shared --upstream-id "$upstream" --secret-from env:ACCOUNT
unset token
efferian upstream discover ci --account ci-reader -o json | tee catalog.json
jq '.tools[] | {name: .tool.name, contract_digest}' catalog.json
```

Expect `list_jobs` and `list_queues`. A read with `upstream get` returns the last successful catalog. It never refreshes that catalog. Discovery without `--account` sends no credentials. A credential bound to one upstream cannot be used with another destination or a managed tool. Use `--upstream-id` again when [rotating it](portable-tools.md#shared-credentials).

## Prepare a reference

Use the deployment's `bindings` to map local names to the registered service and shared account. The method name is exact. Review the destination, selected method, contract digest, runtime and credential version before staging.

```bash
cat >jobs.yaml <<'YAML'
name: jobs
runtime_ms: 10000
upstream_ref:
  upstream: service
  tool_name: list_jobs
  account_mode: shared_account
account: reader
YAML
cat >deployment.yaml <<'YAML'
operations: [./jobs.yaml]
bindings: {service: ci, reader: ci-reader}
YAML
efferian check -f deployment.yaml
efferian plan -f deployment.yaml --out plan.json
```

```bash
efferian stage -f deployment.yaml --plan plan.json --out prepared.json
jq '.entries[] | {slug,tool_id,tool_version,definition_digest,review_digest,pins}' prepared.json
```

- `check` validates the files offline. The Hub checks the selected cached contract during planning and staging. A revision freezes the original description, annotations, input and optional output schema, including the values behind any local overrides. Updating another method does not change this revision.
- An upstream reference may set `description` and `annotations`. Only `shared_account` takes an `account`. Use `none` without an account or `caller_bound` to declare a caller requirement. Personal account bindings and external calls are unavailable.
- Omit `input`, `example`, `selector`, `env` and `max_output_bytes`. The runtime limit is the smaller of the Hub limit and 300,000 ms. Deployment `node_ids` apply only to managed operations. A separate `test` can run a managed example in a mixed deployment.

## Review and publish

List precisely the names to expose. This example gives `jobs` the public name `recent_jobs`. Save the report for review. The smaller `release.json` file holds the exact publication, input paths and fingerprints.

```bash
cat >profile.yaml <<'YAML'
slug: builds
discovery_mode: curated
bindings:
  - tool: jobs
    public_name: recent_jobs
    curated_featured: true
YAML
efferian profile plan -f prepared.json --profile profile.yaml \
  --out release.json -o json | tee review.json
jq '{publication_digest,publication,diff,impact}' review.json
```

Check the Hub, history, slug, `expected` base (`absent` or `existing` `profile_id` and `edition_id`) and `access_revision`. Inspect each changed name and position under `diff.bindings`. Match its tool ID and version to `diff.revisions` for targets, paths, limits and fingerprints. Check the static account versions and selected upstream contracts in `publication.dependencies`. A script digest covers the exact code bytes. Compare sensitive fields by digest against trusted sources.

The CLI checks every selected revision against its prepared target and `review_digest` before printing the report or saving the release file. This fingerprint covers the input schema digest, limits, displayed action details and per-field digests. For an external method it includes the registered address, destination and contract digests, and any output schema digest. This lets you verify the original selection without contacting the provider again.

`impact` groups public names by Node or upstream. Compare `before` and `after` for additions and removals. `changed` highlights retained names with changes. Inspect the matching grants. A following grant tracks a new active edition. A pin on the current edition stops applying on replacement. The report describes grant coverage only. Token limits and caller restrictions can narrow access.

When satisfied, publish the reviewed file. Check the returned publication digest against the saved report. Repeating the exact request while the same content is active and all checks still pass returns the same edition.

```bash
efferian publish -f prepared.json --plan release.json -o json | tee issued.json
jq -e --slurpfile plan review.json \
  '.outcome == "created" and .publication_digest == $plan[0].publication_digest' issued.json
edition=$(jq -er .edition_id issued.json)
efferian publish -f prepared.json --plan release.json -o json | \
  jq -e --arg id "$edition" '.outcome == "unchanged" and .edition_id == $id'
efferian profile get builds -o json | tee active.json
```

### Disable and read the archive

Use the current profile ID, active edition ID and access revision together. Disabling ends active publication and advances the access revision. A normal read now returns `null` for `active_edition_id` and `edition`. An explicit read can still retrieve the former edition.

```bash
efferian profile disable builds --profile-id "$(jq -er .profile_id active.json)" \
  --edition-id "$edition" --access-revision "$(jq -er .access_revision active.json)"
efferian profile get builds -o json
efferian profile get builds --edition-id "$edition" -o json
```

To publish again, run `profile plan` against this disabled state, review the new report and publish with that new plan. The profile keeps its ID and last version. Each new edition gets a fresh ID and the next version, even when reissuing earlier content. Replaced and disabled editions are eligible for [cleanup](hub-operations.md#catalog-retention) after 30 days. An explicit request for a missing edition returns 404.

Stop both services. Keep the demo directory private.

```bash
kill "$hub_pid" "$service_pid"
wait "$hub_pid"
wait "$service_pid" || true
```

## Selection and retry rules

- Supply `slug`, `discovery_mode` (`full`, `curated` or `search`) and 1–1,024 ordered `bindings`. You can select a subset or assign multiple names to one prepared tool. Omitting a previously published name removes it from the next edition.
- Each `public_name` is unique and case sensitive. Use 1–128 ASCII letters, digits, dots, underscores or hyphens. Exclude `.`, `..`, `efferian_search`, `efferian_inspect`, `efferian_invoke`, `efferian_execution_get` and `efferian_execution_cancel`.
- Optional `description_override` needs nonblank text. `curated_featured` defaults to false and marks featured entries in curated mode. YAML defaults `execution_mode` to `auto`, with `inline_wait_ms` from 0 to 25,000 (default 15,000). Omit the wait for `async`. The wire format always specifies the mode.
- Each source file and request is limited to 256 KiB. The normalized publication, including expanded defaults, must also fit. Reports returned by the Hub are limited to 8 MiB. Planning and publishing also check that the reply to an immediate retry would fit. A large change in grant coverage can exceed that limit even when the first reply fits. Local plan, prepared and release files are limited to 16 MiB each and written with mode `0600` to new paths. Keep them and the source files trusted. SHA-256 fingerprints detect edits but cannot authenticate authors.
- Profile planning and publication recheck the complete prepared deployment locally. Only selected revisions and dependencies are checked for freshness by the Hub. Newer tool versions never replace the selected versions automatically. Changing the deployment, code or example requires new tool preparation. A profile-only edit needs a new profile plan.
- **Lost publish response** — keep the original files. Retry with exactly the same prepared file and plan. A creation plan (`expected: absent`) can resolve to `unchanged` only at version 1; an update plan (`expected: existing`) can resolve to `unchanged` only against the active edition or its immediate previous edition. The Hub checks authorization, access revision and dependencies again. It never returns a matching archived edition as success.
- **Conflict** — inspect current state before reviewing a new plan. A different intervening publication or a change to access can invalidate the base. For a collected revision, a rotated static credential or a changed selected method, repeat tool planning and staging first. A rotation alone does not rewrite an active edition. An explicit new publication records the reviewed secret version.

## HTTP operations

Use a live Hub, a full human administrator and [all installation headers](hub-operations.md#verify-the-installation), including on reads. See the [OpenAPI document](../contracts/openapi-hub.json) for exact request and response types.

| Method and path | Request and result |
| --- | --- |
| `PUT /v1/upstreams/{slug}` | Send the registration fields and `expected` with `kind: absent` or `kind: existing` plus `upstream_id` and `config_version`. Returns 201 on creation, otherwise 200. |
| `GET /v1/upstreams/{slug}` | Read the destination summary and cached methods. |
| `POST /v1/upstreams/{slug}/discover` | Send `upstream_id`, `config_version` and an optional `account` pin. Returns the complete new catalog on success. |
| `POST /v1/profiles/{slug}/plan` | Send `discovery_mode`, `ordered_bindings` and `dependencies` with both `static_accounts` and `selected_upstreams`, including empty arrays. Each binding identifies a tool by `tool_id`, `tool_version` and `definition_digest`. Returns a publication, predicted outcome, diff and impact without writing. |
| `POST /v1/profiles/{slug}/publish` | Send exactly the returned `publication` object. Returns 201 for each new edition (`created` or `updated`), 200 for `unchanged`. |
| `GET /v1/profiles/{slug}` | Read the active state. Supply a single `edition_id` query parameter to select an exact retained edition. |
| `POST /v1/profiles/{slug}/disable` | Send `profile_id`, `edition_id` and `access_revision` from the reviewed active state. Returns 200 on success. |

Malformed requests return `400 invalid_input`. Stale conditions return `409 revision_conflict`. A size violation returns `413 body_too_large`. For `503 storage_pressure` or `503 overloaded`, check [Hub capacity](hub-operations.md#verify-the-installation) before retrying. There are no profile drafts, profile updates by PUT, enable or invoke routes, or public grant-management operations.
