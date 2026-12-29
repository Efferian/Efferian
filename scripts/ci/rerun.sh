#!/bin/bash
set -euo pipefail

usage() {
    echo 'Use make rerun case=PACKAGE/TARGET/FEATURES/EXACT_NAME (partial run)' >&2
    exit 2
}

# Accept UTF-8 bytes in Rust names independently of the caller's locale.
export LC_ALL=C
identifier=$'a-zA-Z0-9_\200-\377'
[[ ${TEST_CASE:-} =~ ^(efferian-[a-z0-9-]+)/([^/]+)/(default|process|openapi|schema-regex)/([${identifier}:#]+)$ ]] || usage
crate=${BASH_REMATCH[1]}
target=${BASH_REMATCH[2]}
feature=${BASH_REMATCH[3]}
name=${BASH_REMATCH[4]}
echo "Partial run only: $TEST_CASE"
# An integration test named lib or bin is distinct from a unit test.
if [[ $target == lib ]]; then
    selection=(--lib)
elif [[ $target =~ ^(bin|test):([${identifier}-]+)$ ]]; then
    selection=("--${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")
else
    usage
fi
case "$crate/$feature" in
    */default) ;;
    efferian-platform/process) selection+=(--features process) ;;
    efferian-protocol/openapi) selection+=(--no-default-features --features openapi) ;;
    efferian-protocol/schema-regex) selection+=(--no-default-features --features schema-regex) ;;
    *) usage ;;
esac

# DevKit 0.6.0 read-only exec uses tmpfs. Writable exec invalidates setup.
# Use the admitted image and keep Cargo's compiler hooks and fingerprints
# consistent with the normal tests so the focused run reuses their target.
make doctor
limits=$(sh .devkit/runtime/devkit.sh exec --toolchain rust --network none -- printenv CARGO_BUILD_JOBS RUST_TEST_THREADS)
if [[ ! $limits =~ ^([1-9][0-9]*)$'\n'([1-9][0-9]*)$ ]]; then
    echo "Expected the DevKit build and test thread limits." >&2
    exit 1
fi
jobs=${BASH_REMATCH[1]} threads=${BASH_REMATCH[2]}
exec 9<.devkit/state/task.lock
flock --exclusive --timeout 120 9
image=$(sed -nE 's/^ *"imageId": "(sha256:[0-9a-f]{64})",$/\1/p' .devkit/state/rust-image.json)
if [[ ! $image =~ ^sha256:[0-9a-f]{64}$ || -L target ]]; then
    echo "Expected a prepared Rust image and a local target directory." >&2
    exit 1
fi
cache=${DEVKIT_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/docouno/devkit}
mkdir -p .artifacts/ci target
log=$(mktemp .artifacts/ci/rerun.XXXXXXXX)
trap 'rm -f -- "$log"' EXIT
# Docker parses --mount as CSV. Quote whole source fields and double quotes.
root=${PWD//\"/\"\"}
cache=${cache//\"/\"\"}
docker run --rm --init --pull never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" --tmpfs /tmp:exec,size=1536m \
    --mount "type=bind,\"source=$root\",target=/workspace,readonly" \
    --mount "type=bind,\"source=$root/target\",target=/workspace/target" \
    --mount "type=bind,\"source=$cache/cargo\",target=/cache/cargo,readonly" \
    --workdir /workspace -e HOME=/tmp/devkit-home -e CI=true -e RUSTUP_AUTO_INSTALL=0 \
    -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/workspace/target -e CARGO_INCREMENTAL=0 \
    -e RUSTC=/usr/local/cargo/bin/rustc -e RUSTDOC=/usr/local/cargo/bin/rustdoc \
    -e RUSTC_WRAPPER= -e RUSTC_WORKSPACE_WRAPPER= -e CARGO_NET_GIT_FETCH_WITH_CLI=false \
    -e RUSTFLAGS= -e CARGO_ENCODED_RUSTFLAGS= -e RUSTDOCFLAGS= -e CARGO_ENCODED_RUSTDOCFLAGS= \
    -e CARGO_BUILD_JOBS="$jobs" -e RUST_TEST_THREADS="$threads" \
    "$image" cargo test --locked --offline -p "$crate" "${selection[@]}" -- --exact "$name" | tee "$log"
# A test can launch itself in a child process. The final summary belongs
# to the requested harness, even when the child also printed a result.
if ! grep -Fxq -e "test $name ... ok" -e "test $name - should panic ... ok" "$log" ||
    [[ $(grep '^test result:' "$log" | tail -1) != 'test result: ok. 1 passed; 0 failed; 0 ignored;'* ]]; then
    echo "Expected exactly one passing test for $TEST_CASE. Check the name, features and ignored cases." >&2
    exit 1
fi
