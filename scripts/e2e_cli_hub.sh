#!/bin/sh
set -eu
umask 077

work=$(mktemp -d)
hub_pid=
cleanup() {
    if [ -n "$hub_pid" ]; then
        kill "$hub_pid" 2>/dev/null || :
        wait "$hub_pid" 2>/dev/null || :
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

hub=./target/debug/efferian-hub
cli=./target/debug/efferian

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

eff() {
    "$cli" --config-dir "$work/config" "$@"
}

contains() {
    grep -Fq -- "$2" "$1" || fail "Expected $2 in ${1##*/}"
}

json_string() {
    sed -n "s/^[[:space:]]*\"$2\": \"\([^\"]*\)\".*$/\1/p" "$1"
}

"$hub" init --state-dir "$work/hub" --admin-token-out "$work/admin.token"
"$hub" serve --state-dir "$work/hub" --listen 127.0.0.1:0 >"$work/hub.log" 2>&1 &
hub_pid=$!

bound=
for attempt in $(seq 1 100); do
    bound=$(sed -n 's/^Hub listening on \(127\.0\.0\.1:[0-9][0-9]*\)$/\1/p' "$work/hub.log")
    [ -z "$bound" ] || break
    kill -0 "$hub_pid" || fail "Hub stopped before binding"
    sleep 0.05
done
[ -n "$bound" ] || fail "Hub did not report its loopback listener"

eff --context admin auth login --hub "http://$bound" --token-stdin <"$work/admin.token"
eff status --output json >"$work/admin.status"
contains "$work/admin.status" '"kind": "admin"'
contains "$work/admin.status" '"admin_status":'

export EFFERIAN_E2E_VALUE=example
cat >"$work/efferian.yaml" <<'YAML'
principals:
  - name: e2e-member
    kind: member
accounts:
  - slug: build-env
    visibility: shared
    secret:
      kind: secret_kv
      entries:
        CI_KEY: "env:EFFERIAN_E2E_VALUE"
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
      - public_name: echo-v1
        tool: echo
        tool_version: 1
YAML

eff apply -f "$work/efferian.yaml" --publish --discover --dry-run --output json >"$work/dry-run.json"
contains "$work/dry-run.json" '"dry_run": true'
contains "$work/dry-run.json" '"operations": []'
eff node list -o json >"$work/nodes.json"
contains "$work/nodes.json" '"items": []'
eff tool list -o json >"$work/tools.json"
contains "$work/tools.json" '"items": []'
eff profile list -o json >"$work/profiles.json"
contains "$work/profiles.json" '"items": []'
eff account list --visibility shared -o json >"$work/accounts.json"
contains "$work/accounts.json" '"items": []'
if eff principal get e2e-member >"$work/dry-principal.out" 2>"$work/dry-principal.err"; then
    fail "dry-run created a principal"
fi
contains "$work/dry-principal.err" 'not_found'

capture_versions() {
    dir=$1
    mkdir "$dir"
    eff tool get echo -o json >"$dir/tool.json"
    eff profile get ci -o json >"$dir/profile.json"
    eff account get build-env --visibility shared -o json >"$dir/account.json"
    grep -E '"(current_version|published_version|secret_version)"' \
        "$dir/tool.json" "$dir/profile.json" "$dir/account.json" | cut -d: -f2-
}
eff apply -f "$work/efferian.yaml" --publish -o json >"$work/created.json"
[ "$(grep -Fc '"outcome": "created"' "$work/created.json")" = 5 ] || fail "Expected five created outcomes"
capture_versions "$work/first" >"$work/first.versions"
contains "$work/first/tool.json" '"current_version": 1'
contains "$work/first/profile.json" '"published_version": 1'
contains "$work/first/account.json" '"secret_version": 1'
eff apply -f "$work/efferian.yaml" --publish -o json >"$work/unchanged.json"
[ "$(grep -Fc '"outcome": "unchanged"' "$work/unchanged.json")" = 5 ] || fail "Expected five unchanged outcomes"
capture_versions "$work/second" >"$work/second.versions"
cmp "$work/first.versions" "$work/second.versions"

export EFFERIAN_E2E_VALUE=rotated
eff apply -f "$work/efferian.yaml" --publish -o json >"$work/rotated.json"
[ "$(grep -Fc '"outcome": "updated"' "$work/rotated.json")" = 1 ] || fail "Expected only the account to update"
capture_versions "$work/rotated" >"$work/rotated.versions"
contains "$work/rotated/tool.json" '"current_version": 1'
contains "$work/rotated/profile.json" '"published_version": 1'
contains "$work/rotated/account.json" '"secret_version": 2'

sed 's/value: hello}/value: updated}/' "$work/efferian.yaml" >"$work/new-tool.yaml"
eff apply -f "$work/new-tool.yaml" -o json >"$work/new-tool.json"
[ "$(grep -Fc '"outcome": "updated"' "$work/new-tool.json")" = 2 ] || fail "Expected the tool and profile draft to update"
capture_versions "$work/new-tool" >"$work/new-tool.versions"
contains "$work/new-tool/tool.json" '"current_version": 2'
contains "$work/new-tool/profile.json" '"published_version": 1'
contains "$work/new-tool/account.json" '"secret_version": 2'
sed -n '/"draft_bindings": \[/,/"published_edition":/p' "$work/new-tool/profile.json" >"$work/draft.json"
contains "$work/draft.json" '"tool_version": 1'
contains "$work/draft.json" '"tool_version": 2'
eff apply -f "$work/new-tool.yaml" --publish -o json >"$work/new-edition.json"
eff profile get ci -o json >"$work/new-profile.json"
contains "$work/new-profile.json" '"published_version": 2'

# A deployment-specific runtime limit is checked by the real Hub during apply.
sed -e 's/e2e-member/e2e-retry/' -e 's/slug: echo/slug: echo-retry/' \
    -e 's/tool: echo/tool: echo-retry/' -e 's/slug: ci/slug: retry-ci/' \
    -e 's/runtime_ms: 1000/runtime_ms: 999999999/' \
    "$work/efferian.yaml" >"$work/partial.yaml"
if eff apply -f "$work/partial.yaml" --publish -o json >"$work/partial.json" 2>"$work/partial.err"; then
    fail "Expected the Hub to reject a tool exceeding its runtime limit"
fi
contains "$work/partial.json" '"failure":'
contains "$work/partial.json" '"resource": "echo-retry"'
contains "$work/partial.json" '"code": "invalid_input"'
eff principal get e2e-retry -o json >"$work/committed.json"
contains "$work/committed.json" '"name": "e2e-retry"'
sed 's/runtime_ms: 999999999/runtime_ms: 1000/' "$work/partial.yaml" >"$work/retry.yaml"
eff apply -f "$work/retry.yaml" --publish -o json >"$work/retried.json"
[ "$(grep -Fc '"outcome": "unchanged"' "$work/retried.json")" = 2 ] || fail "Expected the completed operations to be unchanged"
[ "$(grep -Fc '"outcome": "created"' "$work/retried.json")" = 3 ] || fail "Expected the remaining operations to complete"

eff principal get e2e-member -o json >"$work/member.json"
member_id=$(json_string "$work/member.json" principal_id)
[ -n "$member_id" ] || fail "Missing Member principal ID"
eff grant put "$member_id" discover --profile ci -o json >"$work/grant.json"
contains "$work/grant.json" '"outcome": "created"'
eff token create "$member_id" --label smoke --ttl 15m -o json >"$work/member.token" 2>"$work/member-issued"
[ "$(wc -l <"$work/member.token")" = 1 ] || fail "Expected only the Member token on stdout"
grep -Eq '^eff_tok_[^[:space:]]+$' "$work/member.token" || fail "Invalid Member token output"

if [ -c /dev/full ]; then
    if eff token create "$member_id" --label unwritable --ttl 15m >/dev/full 2>"$work/write-error"; then
        fail "Expected an output error for the issued token"
    fi
    lost_id=$(sed -n "s/.*efferian token revoke \(tok_[a-z0-9]*\)'.*/\1/p" "$work/write-error")
    [ -n "$lost_id" ] || fail "Missing revocation ID after credential output failed"
    eff token revoke "$lost_id" >"$work/revoked.json"
fi

eff --context member auth login --hub "http://$bound" --token-file "$work/member.token"
eff status -o json >"$work/member.status"
contains "$work/member.status" '"kind": "member"'
if grep -q '"admin_status":' "$work/member.status"; then
    fail "Member status contains admin data"
fi
eff --context admin status -o json >"$work/admin-again.status"
contains "$work/admin-again.status" '"kind": "admin"'
eff context set-profile ci
# An enrollment ticket alone does not register a Node or expose its tool.
eff tools -o json >"$work/discovery.json"
contains "$work/discovery.json" '"items": []'
if eff tools get echo -o json >"$work/discovered.json" 2>"$work/discovered.err"; then
    fail "A managed tool with no enrolled Node is visible"
fi
contains "$work/discovered.err" 'not_found'
eff context use admin

[ "$(stat -c %a "$work/config")" = 700 ] || fail "The configuration directory is not mode 0700"
[ "$(stat -c %a "$work/config/config.toml")" = 600 ] || fail "The configuration file is not mode 0600"
set -- "$work/config"/tok-*.secret
[ "$#" = 2 ] || fail "Expected two independent context credentials"
for credential in "$@"; do
    [ "$(stat -c %a "$credential")" = 600 ] || fail "Context credential is not mode 0600"
done

eff node enroll lab-node --tag lab --ttl 15m -o json >"$work/enrollment.token" 2>"$work/enrollment.command"
[ "$(wc -l <"$work/enrollment.token")" = 1 ] || fail "Expected only the enrollment ticket on stdout"
grep -Eq '^[^[:space:]]+$' "$work/enrollment.token" || fail "Invalid enrollment ticket output"
contains "$work/enrollment.command" 'efferian-node enroll'
contains "$work/enrollment.command" '--token-stdin'
if grep -Fq -f "$work/enrollment.token" "$work/enrollment.command"; then
    fail "Enrollment instruction leaked the ticket"
fi

eff events --follow=false --kinds profile.published >"$work/published-events.json"
grep -Eq '"kind":[[:space:]]*"profile[.]published"' "$work/published-events.json" \
    || fail "Expected the profile publication event"
eff execution list -o json >"$work/executions.json"
contains "$work/executions.json" '"items": []'
if eff call echo --profile ci --wait-ms 0 >"$work/call.out" 2>"$work/call.err"; then
    fail "Expected the managed call to fail with no enrolled Node"
fi
contains "$work/call.err" 'not_found'
printf '%s\n' 'CLI and Hub end-to-end checks passed'
