#!/bin/bash
set -euo pipefail

suite=$1
image=$2
fail() {
    echo "$suite: $*" >&2
    exit 1
}

read -r run binary < ".artifacts/ci/$suite"
[[ $run == "${EFFERIAN_TEST_RUN:?}" && $binary =~ ^target/debug/deps/$suite-[0-9a-f]+$ && -x $binary ]] ||
    fail "missing or stale test executable"
[[ -x target/debug/efferian-hub ]] || fail "missing Hub"

work=$(mktemp -d .artifacts/ci/"$suite".XXXXXXXX)
container=
cleanup() {
    status=$?
    if [[ -n $container ]]; then
        docker container rm --force "$container" >/dev/null || status=1
    fi
    rm -rf -- "$work" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
options=(--network none
    --mount "type=bind,source=$PWD/target,target=/workspace/target,readonly")
tests=(--ignored)
case "$suite" in
    ssh_e2e)
        [[ -x target/debug/efferian-node ]] || fail "missing Node"
        options+=(-e EFFERIAN_HUB_BIN=/workspace/target/debug/efferian-hub
            -e EFFERIAN_NODE_BIN=/workspace/target/debug/efferian-node)
        ;;
    hub_cli)
        mkdir -m 700 "$work/tmp"
        filesystem=$(stat -f -c %T "$work/tmp")
        [[ $filesystem != tmpfs && $filesystem != ramfs ]] || fail "recovery requires disk-backed storage"
        free=$(df -B1 --output=avail "$work/tmp" | tail -1)
        (( free >= 5 * 1024 * 1024 * 1024 )) || fail "recovery requires 5 GiB free after compilation"
        options+=(--user "$(id -u):$(id -g)" -e TMPDIR=/recovery
            --mount "type=bind,source=$PWD/$work/tmp,target=/recovery")
        tests+=(--exact "$(cat scripts/ci/hub_cli.tests)")
        ;;
    *) fail "unknown suite" ;;
esac

echo "Isolated run: $suite ($binary)"
container=$(docker create "${options[@]}" "$image" "/workspace/$binary" "${tests[@]}")
timeout --kill-after=20s 15m docker start --attach "$container" | tee "$work/output"
sed -n 's/^test \(.*\) \.\.\. ok$/\1/p' "$work/output" | LC_ALL=C sort |
    diff -u "scripts/ci/$suite.tests" -
