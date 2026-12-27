#!/bin/bash
set -euo pipefail

usage() {
    echo 'Use make rerun case=PACKAGE/TARGET/FEATURES/EXACT_NAME (partial run)' >&2
    exit 2
}

[[ ${TEST_CASE:-} =~ ^(efferian-[a-z0-9-]+)/([a-zA-Z0-9_-]+)/(default|process|openapi)/([a-zA-Z0-9_:]+)$ ]] || usage
crate=${BASH_REMATCH[1]}
target=${BASH_REMATCH[2]}
feature=${BASH_REMATCH[3]}
name=${BASH_REMATCH[4]}
echo "Partial run only: $TEST_CASE"
case "$target" in
    lib) selection=--lib ;;
    bin)
        bin=$crate
        if [[ $crate == efferian-cli ]]; then bin=efferian; fi
        selection="--bin $bin" ;;
    *) selection="--test $target" ;;
esac
case "$crate/$feature" in
    */default) ;;
    efferian-platform/process) selection+=" --features process" ;;
    efferian-protocol/openapi) selection+=" --no-default-features --features openapi" ;;
    *) usage ;;
esac

if [[ $crate == efferian-hub ]]; then
    make build-cli
fi
# Only this local command requests the writable, disk-backed Cargo target.
# Do not let Cargo turn a stale name (zero matches) into a successful rerun.
mkdir -p .artifacts/ci
log=$(mktemp .artifacts/ci/rerun.XXXXXXXX)
trap 'rm -f -- "$log"' EXIT
make exec toolchain=rust write=1 \
    command="cargo test --locked --offline -p $crate $selection -- --exact $name" | tee "$log"
# A test can launch itself in a child process. The final summary belongs
# to the requested harness, even when the child also printed a result.
if ! grep -Fxq "test $name ... ok" "$log" ||
    [[ $(grep '^test result:' "$log" | tail -1) != 'test result: ok. 1 passed; 0 failed; 0 ignored;'* ]]; then
    echo "Expected exactly one passing test for $TEST_CASE. Check the name, features and ignored cases." >&2
    exit 1
fi
