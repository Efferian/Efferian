#!/bin/sh
set -eu
umask 077

hub=./target/debug/efferian-hub
node=./target/debug/efferian-node
cli=./target/debug/efferian
for binary in "$hub" "$node" "$cli"; do
    if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
        printf 'Missing executable %s. Run make e2e_cli_hub\n' "$binary" >&2
        exit 127
    fi
done

work=$(mktemp -d)
hub_pid=
node_pid=
second_pid=

cleanup() {
    for pid in "$node_pid" "$second_pid" "$hub_pid"; do
        [ -n "$pid" ] || continue
        kill -KILL "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    done
    rm -rf "$work"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

eff() {
    timeout -k 2 15 "$cli" --config-dir "$work/config" "$@"
}

contains() {
    grep -Fq -- "$2" "$1" || fail "Missing $2 in $1"
}

json_string() {
    sed -n "s/^[[:space:]]*\"$2\": \"\([^\"]*\)\".*$/\1/p" "$1"
}

# Read only the listener line printed after the server is ready.
listener() {
    attempt=0
    while [ "$attempt" -lt 200 ]; do
        addr=$(sed -n 's/^Hub listening on \(127\.0\.0\.1:[0-9][0-9]*\)$/\1/p' "$2")
        if [ -n "$addr" ]; then
            printf '%s\n' "$addr"
            return
        fi
        kill -0 "$1" || fail "Hub stopped before binding"
        sleep 0.05
        attempt=$((attempt + 1))
    done
    fail "Hub did not report its loopback listener"
}

start_hub() {
    : >"$work/$1.log"
    "$hub" serve --state-dir "$work/$1" --listen "$2" >"$work/$1.log" 2>&1 &
    hub_pid=$!
    bound=$(listener "$hub_pid" "$work/$1.log")
    url="http://$bound"
}

stop() {
    kill -TERM "$1"
    attempt=0
    while kill -0 "$1" 2>/dev/null; do
        [ "$attempt" -lt 200 ] || fail "Process $1 did not stop after TERM"
        sleep 0.05
        attempt=$((attempt + 1))
    done
    wait "$1" || fail "Unclean shutdown of $1"
}

login() {
    eff --context admin auth login --hub "$url" --token-stdin "$@"
}

status() {
    eff --context admin status -o json >"$work/status"
    contains "$work/status" '"kind": "admin"'
    contains "$work/status" "\"mode\": \"$1\""
    principal_id=$(json_string "$work/status" principal_id)
    hub_id=$(json_string "$work/status" hub_id)
    history=$(json_string "$work/status" history_id)
    [ -n "$principal_id" ] || fail "Missing principal ID"
    [ -n "$hub_id" ] || fail "Missing Hub ID"
    [ -n "$history" ] || fail "Missing history ID"
}

# Generate exactly one event per iteration. The issued credential goes to
# private stdout only. The CLI reports a separate public ID for revocation.
advance() {
    count=0
    while [ "$count" -lt "$1" ]; do
        eff token create "$principal_id" --label smoke --ttl 15m >"$work/token" 2>"$work/issued"
        [ "$(wc -l <"$work/token")" = 1 ] || fail "Expected only the API token on stdout"
        grep -Eq '^eff_tok_[^[:space:]]+$' "$work/token" || fail "Invalid API token output"
        if grep -Fq -f "$work/token" "$work/issued"; then fail "Token leaked to stderr"; fi
        id=$(sed -n 's/^Token ID \(tok_[a-z0-9]*\)$/\1/p' "$work/issued")
        [ -n "$id" ] || fail "Missing token ID"
        eff token revoke "$id" >/dev/null
        count=$((count + 1))
    done
}

cursor_at_seven() {
    eff events --follow=false >"$work/events"
    contains "$work/events" '"latest_seq":7,'
    cursor=$(sed -n 's/.*"next_cursor":"\(cur2_[A-Za-z0-9_-]*\)".*/\1/p' "$work/events")
    [ -n "$cursor" ] || fail "Expected a history-bound cursor"
    printf '%s\n' "$cursor"
}

# Require a normal application error. A timeout, signal or missing command
# cannot stand in for the expected rejection.
reject() {
    if "$@" >"$work/rejected.out" 2>"$work/rejected.err"; then
        fail "Expected rejection"
    else
        [ "$?" = 1 ] || fail "Unexpected exit status on rejection"
    fi
    [ ! -s "$work/rejected.out" ] || fail "Unexpected output on rejection"
}

"$hub" init --state-dir "$work/hub" --admin-token-out "$work/admin.token"
start_hub hub 127.0.0.1:0
original_addr=$bound
login <"$work/admin.token" >/dev/null
status live
original_hub=$hub_id
original_history=$history
contains "$work/status" '"events_head_seq": 0'
config="$work/config/config.toml"
contains "$config" "version = 2"
contains "$config" "$original_hub"
contains "$config" "$original_history"
[ "$(stat -c %a "$work/config")" = 700 ] || fail "Config directory is not private"
[ "$(stat -c %a "$config")" = 600 ] || fail "Config file is not private"
set -- "$work/config"/tok-*.secret
[ "$#" = 1 ] || fail "Expected one credential"
[ "$(stat -c %a "$1")" = 600 ] || fail "Credential is not private"

snapshot="$work/snapshot.sqlite3"
key="$work/hub/hub.master.key"
"$hub" sqlite-snapshot --state-dir "$work/hub" --out "$snapshot"
[ "$(stat -c %a "$snapshot")" = 600 ] || fail "Snapshot is not private"
checksum=$(cksum <"$snapshot")
stop "$hub_pid"
hub_pid=
start_hub hub "$original_addr"
status live
[ "$bound" = "$original_addr" ] || fail "Restart changed the endpoint"
[ "$hub_id" = "$original_hub" ] || fail "Restart changed the Hub ID"
[ "$history" = "$original_history" ] || fail "Restart changed the history ID"

advance 7
old_cursor=$(cursor_at_seven)
reject eff events --after 7 --follow=false
contains "$work/rejected.err" 'HTTP 400'
contains "$work/rejected.err" 'invalid_input'

eff node enroll lab-node --tag lab --ttl 15m >"$work/ticket" 2>"$work/command"
[ "$(wc -l <"$work/ticket")" = 1 ] || fail "Expected the enrollment ticket alone on stdout"
grep -Eq '^[^[:space:]]+$' "$work/ticket" || fail "Invalid ticket output"
contains "$work/command" 'efferian-node enroll'
contains "$work/command" "--hub-id '$hub_id' --history-id '$history' --token-stdin"
if grep -Fq -f "$work/ticket" "$work/command"; then fail "Enrollment hint leaked the ticket"; fi

timeout -k 2 15 "$node" enroll --state-dir "$work/node" --hub "$url" \
    --hub-id "$hub_id" --history-id "$history" --token-stdin <"$work/ticket" >"$work/registration"
contains "$work/registration" "hub_id=$hub_id"
contains "$work/registration" "history_id=$history"
node_id=$(sed -n 's/^node_id=//p' "$work/registration")
[ -n "$node_id" ] || fail "Node did not report its ID"
"$node" serve --state-dir "$work/node" >"$work/node.log" 2>&1 &
node_pid=$!
attempt=0
while :; do
    eff node get "$node_id" -o json >"$work/node.status"
    if grep -Fq '"live_status": "ready"' "$work/node.status"; then break; fi
    kill -0 "$node_pid" || fail "Node stopped before Ready"
    [ "$attempt" -lt 100 ] || fail "Node did not reach Ready"
    sleep 0.05
    attempt=$((attempt + 1))
done
stop "$node_pid"
node_pid=
stop "$hub_pid"
hub_pid=

mkdir "$work/direct"
cp "$snapshot" "$work/direct/hub.sqlite3"
cp "$key" "$work/direct/hub.master.key"
reject timeout -k 2 10 "$hub" serve --state-dir "$work/direct" --listen 127.0.0.1:0
contains "$work/rejected.err" 'snapshot cannot be opened directly'
if [ -e "$work/direct/hub.sqlite3-wal" ] || [ -e "$work/direct/hub.sqlite3-shm" ]; then
    fail "Direct serve opened the snapshot in WAL mode"
fi
cmp "$snapshot" "$work/direct/hub.sqlite3"

for destination in first second; do
    "$hub" restore --snapshot "$snapshot" --state-dir "$work/$destination" --master-key "$key" \
        --admin-token-out "$work/$destination.token"
    [ "$(cksum <"$snapshot")" = "$checksum" ] || fail "Restore modified the snapshot"
done
start_hub first "$original_addr"
[ "$bound" = "$original_addr" ] || fail "Recovery did not reuse the original endpoint"
cp "$config" "$work/old-config"
reject login <"$work/first.token"
contains "$work/rejected.err" '--accept-history-change'
cmp "$config" "$work/old-config"
login --accept-history-change <"$work/first.token" >/dev/null
status recovery
[ "$hub_id" = "$original_hub" ] || fail "Restore changed the Hub ID"
[ "$history" != "$original_history" ] || fail "Restore reused the original history ID"
first_history=$history
contains "$config" "$first_history"
contains "$work/status" '"events_head_seq": 0'

: >"$work/second.log"
"$hub" serve --state-dir "$work/second" --listen 127.0.0.1:0 >"$work/second.log" 2>&1 &
second_pid=$!
second_addr=$(listener "$second_pid" "$work/second.log")
timeout -k 2 15 "$cli" --config-dir "$work/other" --context second auth login \
    --hub "http://$second_addr" --token-stdin <"$work/second.token" >/dev/null
timeout -k 2 15 "$cli" --config-dir "$work/other" status -o json >"$work/other.status"
contains "$work/other.status" '"mode": "recovery"'
[ "$(json_string "$work/other.status" hub_id)" = "$original_hub" ] || fail "Second restore changed Hub ID"
other_history=$(json_string "$work/other.status" history_id)
[ -n "$other_history" ] || fail "Missing second history ID"
[ "$other_history" != "$original_history" ] || fail "Second restore reused the original history ID"
[ "$other_history" != "$first_history" ] || fail "Restores reused a history ID"
stop "$second_pid"
second_pid=
stop "$hub_pid"
hub_pid=

start_hub first "$original_addr"
status recovery
[ "$hub_id" = "$original_hub" ] || fail "Recovery Hub ID changed on restart"
[ "$history" = "$first_history" ] || fail "Recovery history changed on restart"
reject timeout -k 2 10 "$node" serve --state-dir "$work/node"
contains "$work/rejected.err" 'Hub history has changed'
reject eff node enroll unavailable
contains "$work/rejected.err" 'HTTP 503'
contains "$work/rejected.err" 'admission_closed'
status recovery
contains "$work/status" '"events_head_seq": 0'

advance 7
fresh_cursor=$(cursor_at_seven)
advance 2
for follow in false true; do
    reject eff events --after "$old_cursor" --follow="$follow"
    contains "$work/rejected.err" 'HTTP 410'
    contains "$work/rejected.err" 'resync_required'
    contains "$work/rejected.err" 'oldest_available_seq=1, latest_seq=9'
done
eff events --after "$fresh_cursor" --follow=false >"$work/resumed"
contains "$work/resumed" '"latest_seq":9,'
seqs=$(tr ',' '\n' <"$work/resumed" | sed -n 's/.*"seq":\([0-9][0-9]*\).*/\1/p')
[ "$seqs" = "$(printf '8\n9')" ] || fail "Expected events 8 and 9 after the new cursor"

if [ -c /dev/full ]; then
    if eff token create "$principal_id" --label unwritable --ttl 15m >/dev/full 2>"$work/write-error"; then
        fail "Expected an output error for the issued token"
    fi
    contains "$work/write-error" '--config-dir and --context'
    contains "$work/write-error" 'unrestricted authorized operator token'
    lost_id=$(sed -n "s/.*efferian token revoke \(tok_[a-z0-9]*\)'.*/\1/p" "$work/write-error")
    [ -n "$lost_id" ] || fail "Missing revocation ID after credential output failed"
    eff token revoke "$lost_id" >/dev/null
fi
stop "$hub_pid"
hub_pid=
printf '%s\n' 'CLI, Hub and Node installation history checks passed'
