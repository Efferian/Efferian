#!/bin/bash
# DevKit calls its loader via sh. Use Bash for PIPESTATUS and pipefail.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail

component=${DEVKIT_TARGET_COMPONENT:?}
[[ $1 == test ]]
mkdir -p .artifacts/ci
log=$(mktemp .artifacts/ci/native.XXXXXXXX)
trap 'rm -f -- "$log"' EXIT
echo "Testing $component (default features)"
sh .devkit/runtime/devkit.sh test 2>&1 | tee "$log" || {
    status=${PIPESTATUS[0]}
    echo "Failed component: $component (default features)" >&2
    awk -v package="${component#packages/}" '
        BEGIN { sub(/^apps\//, "efferian-", package) }
        /Running unittests src\/lib.rs/ { target = "lib" }
        /Running unittests src\/main.rs/ { target = "bin" }
        /Running tests\/.*\.rs / { target = $2; sub(/^tests\//, "", target); sub(/\.rs$/, "", target) }
        /^failures:/ { exit }
        /^test [[:alnum:]_:]+ \.\.\. FAILED$/ && target {
            print "Rerun: make rerun case=" package "/" target "/default/" $2
        }
    ' "$log" >&2
    exit "$((status == 0 ? 1 : status))"
}

# Discovery counts include doctests. Only explicitly owned harnesses may
# contribute ignored cases. Check their names in the current binary below.
case "$component" in
    apps/node) suite=ssh_e2e ;;
    apps/hub) suite=hub_cli ;;
    *) suite= ;;
esac
expected=0
if [[ -n $suite ]]; then
    expected=$(wc -l < "scripts/ci/$suite.tests")
    (( expected > 0 ))
fi
ignored=$(sed -nE 's/^devkit: Rust native test cases: [1-9][0-9]* non-ignored, ([0-9]+) ignored;.*/\1/p' "$log")
if [[ $ignored != "$expected" ]] || ! grep -Eq '^test result: ok\. [1-9]' "$log"; then
    echo "$component: missing test run or unexpected ignored cases (expected $expected, found ${ignored:-unknown})" >&2
    exit 1
fi
[[ -n $suite ]] || exit 0

# Cargo prints the same executable during discovery and execution. Never
# select a file by timestamp or glob in a target shared by local builds.
binary=$(sed -nE "s|^ +Running tests/${suite}[.]rs [(](target/debug/deps/$suite-[0-9a-f]+)[)]$|\\1|p" "$log" | sort -u)
if [[ ! -x $binary || $binary == *$'\n'* ]]; then
    echo "$component: missing or ambiguous $suite test executable" >&2
    exit 1
fi
make --no-print-directory exec app= package= component= toolchain=rust command="/workspace/$binary --ignored --list --format=terse" |
    sed 's/: test$//' | LC_ALL=C sort | diff -u "scripts/ci/$suite.tests" -
printf '%s %s\n' "${EFFERIAN_TEST_RUN:?}" "$binary" > "$log"
mv -T -- "$log" ".artifacts/ci/$suite"
