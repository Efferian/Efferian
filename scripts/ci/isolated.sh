#!/bin/bash
set -euo pipefail

suite=$1
image=$2
fail() {
    echo "$suite: $*" >&2
    exit 1
}

read -r run binary < ".artifacts/ci/$suite"
[[ $run == "${EFFERIAN_TEST_RUN:?}" && $binary =~ ^target/debug/deps/$suite-[0-9a-f]+$ && -f $binary && -x $binary ]] ||
    fail "missing or stale test executable"
[[ -f target/debug/efferian-hub && -x target/debug/efferian-hub ]] || fail "missing Hub"

work=$(mktemp -d .artifacts/ci/"$suite".XXXXXXXX)
container=
owner=
cleanup() {
    status=$? cleanup_failed=0
    trap '' HUP INT TERM
    # The daemon may have created our container even if the CLI never got its ID.
    if [[ -n $owner && ! $container =~ ^[0-9a-f]{64}$ ]]; then
        container=$(docker container ls --all --quiet --no-trunc --filter "label=$owner") || cleanup_failed=1
    fi
    if [[ -n $container ]]; then
        docker container rm --force "$container" >/dev/null || cleanup_failed=1
    fi
    rm -rf -- "$work" || cleanup_failed=1
    exit "$((status ? status : cleanup_failed))"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Docker parses --mount as CSV, including commas and quotes in the checkout.
root=${PWD//\"/\"\"}
options=(--pull never --init --network none
    --mount "type=bind,\"source=$root/target\",target=/workspace/target,readonly")
case "$suite" in
    ssh_e2e)
        [[ -f target/debug/efferian && -x target/debug/efferian ]] || fail "missing CLI"
        [[ -f target/debug/efferian-node && -x target/debug/efferian-node ]] || fail "missing Node"
        echo 'Node SSH tests (default features). Rerun with make test_ssh_e2e'
        options+=(-e EFFERIAN_CLI_BIN=/workspace/target/debug/efferian
            -e EFFERIAN_HUB_BIN=/workspace/target/debug/efferian-hub
            -e EFFERIAN_NODE_BIN=/workspace/target/debug/efferian-node
            --mount "type=bind,\"source=$root/tests/portable.py\",target=/workspace/tests/portable.py,readonly"
            --mount "type=bind,\"source=$root/tests/profiles.py\",target=/workspace/tests/profiles.py,readonly"
            --mount "type=bind,\"source=$root/tests/local_services.py\",target=/workspace/tests/local_services.py,readonly"
            --mount "type=bind,\"source=$root/docs/examples/portable\",target=/workspace/docs/examples/portable,readonly"
            --mount "type=bind,\"source=$root/docs/examples/local\",target=/workspace/docs/examples/local,readonly")
        ;;
    hub_cli)
        echo 'Hub recovery (default features). Rerun with make test-recovery'
        mkdir -m 700 "$work/tmp"
        filesystem=$(stat -f -c %T "$work/tmp")
        [[ $filesystem != tmpfs && $filesystem != ramfs ]] || fail "recovery requires disk-backed storage"
        free=$(df -B1 --output=avail "$work/tmp" | tail -1)
        (( free >= 5 * 1024 * 1024 * 1024 )) || fail "recovery requires 5 GiB free after compilation"
        options+=(--user "$(id -u):$(id -g)" -e TMPDIR=/recovery
            --mount "type=bind,\"source=$root/$work/tmp\",target=/recovery")
        ;;
    *) fail "unknown suite" ;;
esac

echo "Isolated run: $suite ($binary)"
mapfile -t tests < "scripts/ci/$suite.tests"
owner="efferian.test=$run-${work##*/}"
container=$(docker create --label "$owner" "${options[@]}" "$image" "/workspace/$binary" --ignored --exact "${tests[@]}")
[[ $container =~ ^[0-9a-f]{64}$ ]] || fail "missing container ID"
# Bash can interrupt wait and run the cleanup trap while the test is active.
timeout --kill-after=20s 15m docker start --attach "$container" | tee "$work/output" &
wait "$!"
sed -n 's/^test \(.*\) \.\.\. ok$/\1/p' "$work/output" | LC_ALL=C sort |
    diff -u "scripts/ci/$suite.tests" -
