#!/bin/bash
# DevKit calls its loader via sh. Use Bash for pipefail.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail

component=${DEVKIT_TARGET_COMPONENT:?}
[[ $1 == test ]]
mkdir -p .artifacts/ci
log=$(mktemp -d .artifacts/ci/native.XXXXXXXX)
trap 'rm -rf -- "$log"' EXIT
echo "Testing $component (default features)"
# Stream both channels. Cargo's stderr can arrive mid-line in libtest stdout.
{
    sh .devkit/runtime/devkit.sh test 2>&1 1>&3 | tee "$log/cargo" >&2
} 3>&1 | tee "$log/results" || {
    status=$?
    echo "Failed component: $component (default features)" >&2
    awk -v package="${component#packages/}" '
        BEGIN { sub(/^apps\//, "efferian-", package) }
        /^error: test failed, to rerun pass / {
            sub(/`$/, "")
            if ($NF == "--lib") target = "lib"
            if ($(NF-1) == "--bin") target = "bin"
            if ($(NF-1) == "--test") target = $NF
        }
        /^failures:/ { exit }
        /^test [[:alnum:]_:]+ \.\.\. FAILED$/ && target {
            print "Rerun: make rerun case=" package "/" target "/default/" $2
        }
    ' "$log/cargo" "$log/results" >&2
    exit "$status"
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
# Only count complete harnesses. Some tests re-execute a filtered child.
awk -v component="$component" -v expected="$expected" '
    /^devkit: Rust native test cases: [1-9][0-9]* non-ignored, [0-9]+ ignored;/ {
        rows++; discovered = $6; ignored = $8
    }
    /^test result: ok\. .* 0 filtered out;/ { passed += $4; skipped += $8 }
    END {
        if (rows != 1 || passed != discovered || ignored != expected || skipped != expected) {
            printf "%s: discovered %d plus %d ignored, passed %d plus %d ignored (assigned %d)\n", component, discovered, ignored, passed, skipped, expected
            exit 1
        }
    }
' "$log/results" >&2
[[ -n $suite ]] || exit 0

# Cargo prints the same executable during discovery and execution. Never
# select a file by timestamp or glob in a target shared by local builds.
binary=$(sed -nE "s|^ +Running tests/${suite}[.]rs [(](target/debug/deps/$suite-[0-9a-f]+)[)]$|\\1|p" "$log/cargo" | sort -u)
if [[ ! -f $binary || ! -x $binary || $binary == *$'\n'* ]]; then
    echo "$component: missing or ambiguous $suite test executable" >&2
    exit 1
fi
make --no-print-directory exec app= package= component= toolchain=rust command="/workspace/$binary --ignored --list --format=terse" |
    sed 's/: test$//' | LC_ALL=C sort | diff -u "scripts/ci/$suite.tests" -
printf '%s %s\n' "${EFFERIAN_TEST_RUN:?}" "$binary" > "$log/path"
mv -T -- "$log/path" ".artifacts/ci/$suite"
